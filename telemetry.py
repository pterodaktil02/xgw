"""Local, bounded byte accounting; never changes routing or records payload."""
import collections
import contextlib
import http.client
import ipaddress
import json
import sqlite3
import subprocess
import threading
import time

PERIODS={"hour":(3600,60),"day":(86400,300),"week":(604800,3600),"month":(2592000,10800)}
MAX_KEYS=128
def nft_counters(data):
    found={}
    for item in data["nftables"]:
        s=item.get("set",{})
        if s.get("name") in ("client_up","client_down"):
            found[s["name"]]={}
            for e in s.get("elem",[]):
                e=e.get("elem",e)
                key=str(ipaddress.IPv4Address(e["val"]))
                n=e["counter"]["bytes"]
                if not isinstance(n,int) or n<0: raise ValueError("bad counter")
                found[s["name"]][key]=n
    if len(found)!=2: raise ValueError("missing sets")
    up,down=found["client_up"],found["client_down"]
    return {k:(up.get(k,0),down.get(k,0)) for k in up.keys()|down.keys()}

def outbound_counters(payload, tags):
    rows=payload.get("stats",{}).get("outbound",{})
    if not isinstance(rows,dict) or not rows: raise ValueError("stats not enabled")
    result={}
    for tag,key in tags.items():
        row=rows.get(tag)
        if row is None: continue
        pair=(row["uplink"],row["downlink"])
        if any(not isinstance(n,int) or n<0 for n in pair): raise ValueError("bad counter")
        if key in result: result[key]=tuple(a+b for a,b in zip(result[key],pair))
        else: result[key]=pair
    if not result: raise ValueError("stats not ready")
    return result

def deltas(previous,current):
    return {k:tuple(n-o if n>=o else 0 for o,n in zip(previous.get(k,(0,0)),v))
            for k,v in current.items()}

class Traffic:
    def __init__(self,path,source):
        self.path=path
        self.source=source
        self.lock=threading.Lock()
        self.stop=threading.Event()
        self.last={}
        self.pending=collections.defaultdict(lambda:[0,0])
        self.live={}
        self.labels={}
        self.health={}
        self.flush_at=time.monotonic()
        self.error=False
        self.ts=0
    def db(self):
        c=sqlite3.connect(self.path,timeout=3)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA max_page_count=16384")
        c.execute("CREATE TABLE IF NOT EXISTS traffic (resolution INTEGER, ts INTEGER, kind TEXT, key TEXT, up INTEGER, down INTEGER, PRIMARY KEY(resolution,ts,kind,key)) WITHOUT ROWID")
        return c
    def sample(self,kind,identity,values,now):
        old=self.last.get(kind)
        self.last[kind]=(identity,values,now)
        if old is None or old[0]!=identity or now-old[2]>20:
            self.health[kind]="warming";self.live[kind]={};return
        d=deltas(old[1],values)
        elapsed=max(.1,now-old[2])
        self.live[kind]={k:[round(p[0]*8/elapsed),round(p[1]*8/elapsed)] for k,p in d.items()}
        self.health[kind]="available"
        for k,p in d.items():
            if not any(p): continue
            if (kind,k) not in self.pending and sum(1 for x in self.pending if x[0]==kind)>=MAX_KEYS:
                k="other"
            dest=self.pending[kind,k]
            dest[0]+=p[0];dest[1]+=p[1]
    def flush(self,wall):
        # Aggregate once per minute; 24 hours fine resolution, 30 days hourly.
        try:
            with contextlib.closing(self.db()) as c, c:
                for res,keep in ((60,86400),(3600,2592000)):
                    c.execute("DELETE FROM traffic WHERE resolution=? AND ts<?",(res,wall-keep))
                    for (kind,key),(up,down) in self.pending.items():
                        c.execute("INSERT INTO traffic VALUES(?,?,?,?,?,?) ON CONFLICT(resolution,ts,kind,key) DO UPDATE SET up=up+excluded.up,down=down+excluded.down",(res,wall//res*res,kind,key,up,down))
            self.error=False
        except (OSError,sqlite3.Error): self.error=True
        finally: self.pending.clear()
    def run(self):
        while not self.stop.is_set():
            values={}
            try:
                raw=subprocess.check_output(["nft","-j","list","table","ip","xgw_traffic"],timeout=2,stderr=subprocess.DEVNULL)
                values["client"]=("container",nft_counters(json.loads(raw)))
            except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError): pass
            try:
                identity,tags,labels=self.source()
                conn=http.client.HTTPConnection("127.0.0.1",11111,timeout=2)
                try:
                    conn.request("GET","/debug/vars")
                    r=conn.getresponse()
                    raw=r.read(1024*1024+1)
                    if r.status!=200 or len(raw)>1024*1024: raise ValueError()
                finally: conn.close()
                if self.source()[0]!=identity: raise ValueError("core changed")
                values["outbound"]=(identity,outbound_counters(json.loads(raw),tags))
            except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,http.client.HTTPException): labels={}
            now=time.monotonic();wall=int(time.time())
            with self.lock:
                for kind in ("client","outbound"):
                    if kind in values: self.sample(kind,*values[kind],now)
                    else:
                        self.health[kind]="unavailable";self.live[kind]={};self.last.pop(kind,None)
                self.labels=labels;self.ts=wall
                if now-self.flush_at>=60:
                    self.flush(wall);self.flush_at=now
            self.stop.wait(5)
    def report(self,period):
        duration,step=PERIODS[period];wall=int(time.time());start=wall-duration
        res=60 if duration<=86400 else 3600
        with self.lock:
            history=True
            total=collections.defaultdict(lambda:[0,0]);points=collections.defaultdict(lambda:[0,0])
            try:
                with contextlib.closing(self.db()) as c:
                    for kind,key,up,down in c.execute("SELECT kind,key,SUM(up),SUM(down) FROM traffic WHERE resolution=? AND ts>=? GROUP BY kind,key",(res,start//res*res)):
                        total[kind,key]=[up,down]
                    for kind,ts,up,down in c.execute("SELECT kind,(ts / ?)*?,SUM(up),SUM(down) FROM traffic WHERE resolution=? AND ts>=? GROUP BY kind,(ts / ?)",(step,step,res,start//res*res,step)):
                        points[kind,ts]=[up,down]
            except (OSError,sqlite3.Error): history=False
            for (kind,key),(up,down) in self.pending.items():
                t=total[kind,key];t[0]+=up;t[1]+=down
                p=points[kind,wall//step*step];p[0]+=up;p[1]+=down
            result={}
            for kind in ("client","outbound"):
                live=self.live.get(kind,{})
                keys=set(live)|{k for typ,k in total if typ==kind}
                sorted_keys=sorted(keys,key=lambda k:(sum(live.get(k,())),sum(total[kind,k])),reverse=True)
                result[kind]={"status":self.health.get(kind,"warming"),"rate": [sum(v[i] for v in live.values()) for i in (0,1)] if self.health.get(kind)=="available" else None,
                    "total":[sum(v[i] for (typ,k),v in total.items() if typ==kind) for i in (0,1)],
                    "rows":[{"key":k,"rate":live.get(k),"total":total[kind,k]} for k in sorted_keys[:128]],
                    "points":[[ts,*v] for (typ,ts),v in sorted(points.items(),key=lambda i:i[0][1]) if typ==kind],
                    "truncated":len(keys)>128 or (kind=="client" and len(live)>=1024),
                    "groups":{group:sum(sum(v) for (typ,k),v in total.items() if typ==kind and (k.startswith("node-") if group=="proxy" else k==group)) for group in ("proxy","direct","block","other")} }
            return {"period":period,"sample_at":self.ts,"history_ok":history and not self.error,"step":step,"labels":self.labels,**result}
