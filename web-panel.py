#!/usr/bin/env python3
"""Local XGW management and candidate compiler. Never calls RouterOS."""
import argparse
import base64
import binascii
from collections import Counter
import unicodedata
import getpass
import hashlib
import http.client
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, unquote, parse_qs

HERE = Path(__file__).resolve().parent
BASE = Path("/usr/local/share/xgw") if HERE == Path("/usr/local/bin") else HERE
sys.path.insert(0,str(BASE))
from policy_model import LOCAL_DEFAULTS, editable_policy, ordered_rules, PolicyError
from router_policy import validate_plan, digest, prepare_rsc, status_rsc, gate_status_rsc, devices_rsc, router_settings, render_target, configured_plan, make_plan, scripts, bootstrap_check_rsc, bootstrap_rsc, wizard_action_rsc, enabled_plan
from telemetry import Traffic, PERIODS
from geo_browser import GeoBrowser, GeoBrowseError, GeoBusy, asset_signature
from release_check import VERSION, ReleaseCheck, rollback_command, cleanup_command
from subscriptions import MAX_BYTES, MAX_SOURCES, KNOWN_SCHEMES, SUPPORTED_SCHEMES, https_url, SubscriptionError, download_subscription, subscription_nodes
GEN = runpy.run_path(str(BASE/"make-config.py"))
G = runpy.run_path(str(Path("/usr/local/bin/xgw-geo") if HERE == Path("/usr/local/bin") else BASE/"geo-manager.py"))
GEO = G["STATE"]
STATE = GEO.parent/"web"
CONFIG = G["CONFIG"]
SETTINGS = G["SETTINGS"]
DEFAULT = BASE/"geo-settings.example.json"
MAX_BODY = 256*1024
CATALOG_REVISION = 4
BALANCE_KEYS = ("strategy","expected","fallback","probe_url","probe_interval","sampling","timeout")
ROUTING_KEYS = ("default","rules","profiles")
ROUTER_KEYS = ("local_bypass","service")
def replace_fields(base, desired, keys):
    return {**{k:v for k,v in base.items() if k not in keys}, **{k:desired[k] for k in keys if k in desired}}
def xray_policy_digest(policy,mode):
    defaults={"strategy":"leastLoad","expected":1,"fallback":"block","probe_url":"https://www.google.com/generate_204","probe_interval":"10s","sampling":3,"timeout":"4s"}
    return digest({"balance":{k:policy.get(k,defaults[k]) for k in BALANCE_KEYS},"rules":list(ordered_rules(policy)) if mode=="tproxy" else []})

SOURCE_RETRY = 300
CACHE_MAX = MAX_BYTES * 6 + 4096
RELEASE = re.compile(r"release-[a-f0-9]{32}\Z")
FILES = {"config-tproxy.json", "config-socks.json", "router-plan.json", "policy.snapshot.json",
         "router-prepare.rsc", "router-policy.rsc", "router-rollback.rsc", "router-enable.rsc", "router-disable.rsc", "router-status.rsc"}
WIZARD_FILES = {"wizard-disable.rsc":5,"wizard-policy.rsc":6,"wizard-enable.rsc":8,"wizard-status.rsc":9,"wizard-abort.rsc":5}
ITERATIONS = 310000
class Fault(Exception):
    def __init__(self,status,msg,code=None):
        self.status,self.msg=status,msg
        self.code=code or {400:"invalid_request",401:"authentication_required",403:"access_denied",404:"not_found",409:"conflict",413:"payload_too_large",415:"unsupported_media_type",429:"rate_limited",503:"not_ready"}.get(status,"operation_failed")
def atomic(path,obj):
    G["atomic_json"](path,obj)
def read(path,default=None):
    if not path.exists(): return default
    return G["read_json"](path)
def hashfile(path):
    with path.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def password_record(password):
    salt=secrets.token_hex(16)
    return {"salt":salt,"hash":hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),ITERATIONS).hex(),
            "revision":secrets.token_hex(16)}
def password_ok(record,password):
    if not isinstance(password,str) or len(password)>256 or not record: return False
    actual=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(record["salt"]),ITERATIONS).hex()
    return hmac.compare_digest(actual,record["hash"])
def safe_sources(text):
    if not isinstance(text,str) or len(text)>MAX_BODY: raise Fault(400,"Некорректный список подписок")
    lines=[x.strip() for x in text.splitlines() if x.strip() and not x.lstrip().startswith("#")]
    if len(lines)>MAX_SOURCES or any(len(x)>16384 or any(ord(c)<32 for c in x) for x in lines):
        raise Fault(400,"Слишком много или слишком длинные ссылки")
    for x in lines:
        if x.startswith("https://"):
            try: https_url(x)
            except SubscriptionError: raise Fault(400,"Неверная HTTPS-подписка")
        elif x.split("://",1)[0].lower() not in KNOWN_SCHEMES or "://" not in x:
            raise Fault(400,"Допустимы HTTPS-подписки и известные proxy URI")
    return lines
def label(value,limit=120):
    return "".join(c for c in value if ord(c)>=32 and ord(c)!=127)[:limit].strip()
def source_id(url):
    return hashlib.sha256(url.encode()).hexdigest()
def uri_host(url):
    try:
        p=urlsplit(url)
        if p.scheme=="https" or (p.scheme in SUPPORTED_SCHEMES and "@" in p.netloc):
            return label(p.hostname or "")
    except ValueError: pass
    return ""
def match_text(value):
    # Literal case-insensitive Unicode matching, including emoji with/without
    # a presentation selector (e.g. the white flag).
    return unicodedata.normalize("NFC",value).lower().replace("\ufe0e","").replace("\ufe0f","")
def node_title(uri):
    try: return label(unquote(urlsplit(uri).fragment),512)
    except ValueError: return ""
def source_selection(entry):
    return {"exclude_names":entry.get("exclude_names",[]),
            "manual_disabled":entry.get("manual_disabled",[])}
def outbound_digest(node):
    return digest({k:v for k,v in node.items() if k!="tag"})
def selected_row(row,selection):
    row=dict(row)
    row.pop("uri_id",None)
    row.pop("outbound_sha256",None)
    compatible=row["eligible"]
    manual=row.get("id") not in selection["manual_disabled"]
    title=match_text(row["name"])
    filtered=next((term for term in selection["exclude_names"] if match_text(term) in title),None)
    row.update(compatible=compatible,manual_enabled=manual,filter_match=filtered)
    if compatible and filtered is not None:
        row.update(eligible=False,reason="Исключён фильтром: "+filtered)
    elif compatible and not manual:
        row.update(eligible=False,reason="Отключён вручную")
    return row
def inventory_rows(nodes,previous=()):
    # Unique named entries retain manual choices even when credentials/address
    # change. Ambiguous or unnamed entries are distinguished by full URI.
    names=[(uri.split("://",1)[0].lower(),node_title(uri)) for uri in nodes]
    counts=Counter(names)
    previous_ids={r["uri_id"]:r["id"] for r in previous if "uri_id" in r and "id" in r}
    rows=[]
    for i,(uri,key) in enumerate(zip(nodes,names),1):
        row=inspect_node(uri,i)
        uri_id=digest(["uri",uri])
        row["uri_id"]=uri_id
        row["id"]=previous_ids.get(uri_id) or (digest(["named",*key]) if key[1] and counts[key]==1 else uri_id)
        rows.append(row)
    return rows
def source_summary(lines,meta=None):
    meta=meta or {}
    result=[]
    for i,url in enumerate(lines,1):
        key=source_id(url);m=meta.get(key,{})
        host=uri_host(url);kind=url.split("://",1)[0].upper()
        selection=source_selection(m)
        rows=[selected_row(row,selection) for row in m.get("nodes",[])]
        result.append({"index":i,"id":key,"type":kind,"host":host,"name":m.get("name") or host or f"Источник {i}",
                       "updated":m.get("updated"),"checked":m.get("checked"),"error":m.get("error"),
                       "cached":bool(m.get("cache_sha256") and m.get("cache_sha256")==m.get("content_sha256")),
                       "nodes":rows,"count":len(rows) if m.get("updated") else None,
                       "selected_count":sum(row["eligible"] for row in rows),
                       "exclude_names":selection["exclude_names"],
                       "content_sha256":m.get("content_sha256"),
                       "catalog_stale":bool(m.get("updated") and m.get("catalog_revision")!=CATALOG_REVISION),
                       "selection_ready":all("id" in row for row in rows)})
    return result
def inspect_node(uri,i):
    scheme=uri.split("://",1)[0].lower()
    name=node_title(uri)
    row={"name":name or uri_host(uri) or f"{scheme.upper()} {i}","protocol":scheme,"eligible":False,"reason":None}
    if scheme not in SUPPORTED_SCHEMES:
        row["reason"]="Протокол пока не поддерживается"
        return row
    try:
        node=GEN["link_to_outbound"](uri,i)
        row.update(eligible=True,transport=node["streamSettings"]["network"],security=node["streamSettings"]["security"],
                   outbound_sha256=outbound_digest(node))
    except GEN["Invalid"] as e:
        row["reason"]=str(e)
    return row
def path_settings(state=STATE):
    if "XGW_GEO_SETTINGS" in os.environ: return SETTINGS
    return state/"geo-settings.json" if (state/"geo-settings.json").exists() else SETTINGS
def settings_view(state=STATE):
    return G["settings"](path_settings(state),DEFAULT)
def ensure_state():
    if not G["mounted_state"](GEO): raise RuntimeError("dedicated /state mount required")
    if STATE.is_symlink(): raise RuntimeError("invalid state")
    STATE.mkdir(mode=0o700,exist_ok=True)
def provision_install_password(state, enabled=False):
    """One-time local handoff for install.rsc; never log or expose over HTTP."""
    auth=state/"auth.json"
    handoff=state/"install-password.txt"
    if not enabled or auth.exists(): return False
    if handoff.exists(): raise RuntimeError("stale installation credential")
    password=secrets.token_urlsafe(24)
    atomic(auth,password_record(password))
    fd=os.open(handoff,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="ascii") as f:
        f.write(password);f.flush();os.fsync(f.fileno())
    return True

def prepare_cert(state, cert_ip="172.31.255.2"):
    ip = str(ipaddress.IPv4Address(cert_ip))
    cert,key=state/"tls.crt",state/"tls.key"
    if cert.exists() != key.exists(): raise RuntimeError("incomplete TLS pair")
    if not cert.exists():
        with tempfile.TemporaryDirectory(dir=state) as d:
            d=Path(d)
            subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                "-sha256","-days","825","-nodes","-subj","/CN=XGW-local",
                "-addext","subjectAltName=IP:127.0.0.1,IP:"+ip,
                "-keyout",str(d/"key"),"-out",str(d/"cert")],check=True,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            os.chmod(d/"key",0o600);os.chmod(d/"cert",0o600)
            os.replace(d/"key",key);os.replace(d/"cert",cert)
    return cert,key
def config_summary(path):
    c=read(path,{})
    nodes=[]
    for n in c.get("outbounds",[]):
        if n.get("protocol") not in ("vless","hysteria"): continue
        endpoint=n.get("settings",{})
        if n["protocol"]=="vless":
            endpoint=(endpoint.get("vnext") or [{}])[0]
        nodes.append({"tag":n.get("tag",""),"protocol":n["protocol"],
            "transport":n.get("streamSettings",{}).get("network",""),
            "security":n.get("streamSettings",{}).get("security",""),
            "address":label(str(endpoint.get("address","")),253),"port":endpoint.get("port"),
            "outbound_sha256":outbound_digest(n)})
    mode="tproxy" if any(n.get("tag")=="lan-tproxy" for n in c.get("inbounds",[])) else "socks"
    balance=next((x for x in c.get("routing",{}).get("balancers",[]) if x.get("tag")==("pool" if mode=="tproxy" else "probe-pool")),{})
    return {"sha256":hashfile(path) if path.is_file() else None,"nodes":nodes,
            "rules":len(c.get("routing",{}).get("rules",[])),"mode":mode,
            "strategy":balance.get("strategy",{}).get("type"),"burst":bool(c.get("burstObservatory")),
            "balancer_api":c.get("api")=={"tag":"xgw-api","listen":"127.0.0.1:11112","services":["RoutingService"]},
            "fallback":balance.get("fallbackTag") if balance.get("fallbackTag") in ("direct","block") else None}
def parse_observations(payload,tags):
    # Xray 26.11.9 emits milliseconds in delay, but nanoseconds in
    # health_ping.average. Omits false/zero fields (all-failed burst included).
    raw=payload.get("observatory") if isinstance(payload,dict) else None
    if not isinstance(raw,dict): return None
    def number(x):
        if type(x) is int: return x
        if isinstance(x,str) and re.fullmatch(r"[0-9]{1,18}",x): return int(x)
        return None
    result={}
    for tag in tags:
        row=raw.get(tag)
        if not isinstance(row,dict): continue
        stats=row.get("health_ping",row.get("healthPing"))
        samples=failures=None
        if isinstance(stats,dict):
            samples=number(stats.get("all",0))
            failures=number(stats.get("fail",0))
            if samples is None or failures is None or not 0<=failures<=samples<=100000: continue
        tried=number(row.get("last_try_time",row.get("lastTryTime")))
        alive=row.get("alive") is True
        delay=number(row.get("delay"))
        state="pending"
        if alive:
            state="up"
            if delay is None and isinstance(stats,dict):
                average=number(stats.get("average"))
                if average is not None: delay=average//1000000
            if delay is None: delay=0  # proto omits a valid zero when alive
        elif (samples is not None and samples>0 and failures==samples) or (tried is not None and tried>0) or delay==99999999:
            state="down"
        if state!="up" or delay is None or not 0<=delay<99999999: delay=None
        result[tag]={"status":state,"delay_ms":delay,"samples":samples,"failures":failures,
                     "last_try_epoch":tried if tried and 0<tried<4102444800 else None}
    return result
def read_observations(tags):
    # Fixed local endpoint. Never forward raw metrics, command line or errors.
    conn=http.client.HTTPConnection("127.0.0.1",11111,timeout=1.5)
    try:
        conn.request("GET","/debug/vars",headers={"Connection":"close"})
        response=conn.getresponse()
        if response.status!=200: return None
        raw=response.read(512*1024+1)
        if len(raw)>512*1024: return None
        return parse_observations(json.loads(raw),tags)
    except (OSError,ValueError,TypeError,http.client.HTTPException):
        return None
    finally: conn.close()
def parse_balancer(payload,tags):
    # GetBalancerInfo is a read-only snapshot of the actual Xray strategy.
    b=payload.get("balancer") if isinstance(payload,dict) else None
    if not isinstance(b,dict): return None
    principal=b.get("principle_target",b.get("principleTarget")) or {}
    override=b.get("override") or {}
    if not isinstance(principal,dict) or not isinstance(override,dict): return None
    selected=principal.get("tag") or []
    target=override.get("target") or ""
    if not isinstance(selected,list) or any(not isinstance(t,str) or (t and t not in tags) for t in selected): return None
    if not isinstance(target,str) or (target and target not in tags and target not in ("direct","block")): return None
    return {"tags":list(dict.fromkeys(t for t in selected if t)),"override":target or None}

def read_balancer(tags,mode):
    try:
        p=subprocess.run(["xray","api","bi","--server=127.0.0.1:11112","--timeout=1","--json",
                          "pool" if mode=="tproxy" else "probe-pool"],
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=2,check=True)
        if len(p.stdout)>65536: return None
        return parse_balancer(json.loads(p.stdout),tags)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError): return None

class Store:
    def __init__(self,state=STATE,geo=GEO,config=CONFIG,base=BASE,managed=False):
        self.state,self.geo,self.config,self.base=state,geo,config,base
        self.managed=managed
        path=self.config.parent/"router-settings.json"
        self.router=router_settings(read(path)) if path.exists() else None
        self.last_manual_refresh=None
        self.geo_browser=GeoBrowser()
        self.mode=os.environ.get("XGW_MODE","socks")
        self.lock=threading.RLock()
        self.job={"state":"idle"}
        self.operations={}
        self.state.mkdir(mode=0o700,exist_ok=True)
        self.releases=self.state/"releases";self.releases.mkdir(mode=0o700,exist_ok=True)
        self.cache=self.state/"source-cache";self.cache.mkdir(mode=0o700,exist_ok=True)
        # A dead web process cannot leave a permanent build lock.
        for p in self.releases.glob(".build-*"):
            if p.is_dir() and not p.is_symlink(): shutil.rmtree(p,ignore_errors=True)
    def geo_asset(self, kind):
        if kind not in ("geoip","geosite"):
            raise Fault(400,"Неизвестный тип Geo-базы")
        status=read(self.geo/"status.json",{})
        generation=status.get("active")
        if not status.get("core_ready") or status.get("state") not in ("running","checking","indexing","config-checking") or not generation:
            raise Fault(409,"Дождитесь готовности Xray и окончания обновления Geo")
        path=G["asset_dir"](self.geo,generation,G["BUILTIN"])/(kind+".dat")
        facts=status.get("files",{}).get(kind,{})
        version=digest([generation,facts.get("sha256"),asset_signature(path)])
        return path,version,{"generation":generation,"sha256":facts.get("sha256"),
                             "checked_at":facts.get("checked_at")}
    def browse_geo(self,data):
        kind=data.get("kind")
        try:
            path,version,meta=self.geo_asset(kind)
            expected=data.get("version")
            if expected is not None and expected!=version:
                raise Fault(409,"Geo-база обновилась. Откройте актуальную категорию.","geo_changed")
            result=self.geo_browser.browse(kind,path,version,data,meta["sha256"])
            if self.geo_asset(kind)[1]!=version:
                raise Fault(409,"Geo-база обновилась во время просмотра.","geo_changed")
            return {**result,**meta,"kind":kind,"version":version}
        except GeoBusy as exc:
            raise Fault(429,str(exc),"geo_busy") from exc
        except GeoBrowseError as exc:
            raise Fault(400,str(exc),"geo_browse_error") from exc
        except (OSError,G["UpdateError"]) as exc:
            raise Fault(409,"Geo-база недоступна или обновляется. Повторите запрос.","geo_changed") from exc
    def policy(self):
        p=read(self.state/"policy.json")
        if p is None: p=read(self.config.parent/"policy.json",read(self.base/"policy.example.json"))
        if self.router is not None and "service" not in p: p={**p,"service":{"mode":"off","clients":[]}}
        return editable_policy(p)
    def sources(self):
        p=self.state/"sources.json"
        if p.exists(): return read(p,[])
        seed=self.config.parent/"links.txt"
        if seed.exists() and seed.stat().st_size<=MAX_BODY: return safe_sources(seed.read_text(encoding="utf-8-sig"))
        return []
    def source_meta(self):
        path=self.state/"source-meta.json"
        if not path.exists():return {}
        if path.stat().st_size>8*1024**2:raise Fault(400,"Слишком большой каталог подписок")
        return json.loads(path.read_text(encoding="utf-8"))
    def source_at(self,index,expected=None):
        lines=self.sources()
        if type(index) is not int or not 1<=index<=len(lines): raise Fault(400,"Источник не найден")
        uri=lines[index-1]
        if expected is not None and expected!=source_id(uri): raise Fault(409,"Список источников изменился, обновите страницу")
        return uri
    def reveal_source(self,index,expected):
        with self.lock:
            return {"url":self.source_at(index,expected)}
    def cache_path(self,key,sha):
        if not re.fullmatch(r"[a-f0-9]{64}",key) or not isinstance(sha,str) or not re.fullmatch(r"[a-f0-9]{64}",sha):
            raise ValueError("Invalid cache key")
        return self.cache/(key+"-"+sha+".json")
    def cached_source(self,uri):
        # Raw connection URIs are private, never included in status or logs.
        # A content-addressed file is published before its metadata pointer.
        key=source_id(uri)
        entry=self.source_meta().get(key,{})
        sha=entry.get("cache_sha256")
        if not sha or sha!=entry.get("content_sha256"):return None
        try:
            path=self.cache_path(key,sha)
            if path.stat().st_size>CACHE_MAX:return None
            nodes=json.loads(path.read_text(encoding="utf-8"))
            rows=entry.get("nodes",[])
            if (not isinstance(nodes,list) or not 1<=len(nodes)<=256 or
                not all(isinstance(n,str) for n in nodes) or digest(nodes)!=sha or
                len(rows)!=len(nodes) or entry.get("catalog_revision")!=CATALOG_REVISION or
                any(r.get("uri_id")!=digest(["uri",n]) for n,r in zip(nodes,rows))):return None
        except (OSError,ValueError,TypeError,AttributeError):return None
        selection=source_selection(entry)
        name=entry.get("name") or uri_host(uri) or "Источник"
        return [(n,selected_row(row,selection),name) for n,row in zip(nodes,rows)]
    def prune_cache(self,meta):
        keep={k+"-"+v["cache_sha256"]+".json" for k,v in meta.items()
            if isinstance(v.get("cache_sha256"),str)}
        for path in self.cache.glob("*.json"):
            if path.name not in keep:
                try:path.unlink()
                except OSError:pass
    def inspect_source(self,uri):
        key=source_id(uri)
        try:
            nodes=subscription_nodes(download_subscription(uri)) if uri.startswith("https://") else [uri]
            if len(nodes)>256: raise SubscriptionError("subscription exceeds 256 nodes")
            with self.lock:
                previous=self.source_meta().get(key,{}).get("nodes",[])
            rows=inventory_rows(nodes,previous)
        except SubscriptionError as e:
            with self.lock:
                meta=self.source_meta();entry=meta.setdefault(key,{})
                entry.update(checked=G["stamp"](),checked_epoch=time.time(),error=str(e))
                atomic(self.state/"source-meta.json",meta)
            raise Fault(400,"Подписка не обновлена: "+str(e),"subscription_download_failed")
        with self.lock:
            meta=self.source_meta();entry=meta.setdefault(key,{})
            stamp=G["stamp"]();sha=digest(nodes)
            atomic(self.cache_path(key,sha),nodes)
            entry.update(updated=stamp,checked=stamp,checked_epoch=time.time(),error=None,nodes=rows,
                content_sha256=sha,cache_sha256=sha,catalog_revision=CATALOG_REVISION)
            atomic(self.state/"source-meta.json",meta)
            self.prune_cache(meta)
            name=entry.get("name") or uri_host(uri) or "Источник"
        selection=source_selection(entry)
        return [(uri,selected_row(row,selection),name) for uri,row in zip(nodes,rows)]
    def source_settings(self):
        return read(self.state/"source-settings.json",{"auto_update":True,"interval_seconds":86400})
    def save_source_settings(self,data):
        if not isinstance(data,dict) or set(data)!={"auto_update","interval_seconds"} or type(data["auto_update"]) is not bool or type(data["interval_seconds"]) is not int or not 900<=data["interval_seconds"]<=604800:
            raise Fault(400,"Интервал подписок: от 15 минут до 7 суток")
        with self.lock:atomic(self.state/"source-settings.json",data)
    def source_content_hash(self,sources):
        meta=self.source_meta()
        values=[]
        for uri in sources:
            entry=meta.get(source_id(uri),{})
            selection=source_selection(entry)
            content=entry.get("content_sha256")
            # Parser revisions invalidate old candidates even when source URIs are unchanged.
            values.append([content,selection,entry.get("catalog_revision"),entry.get("cache_sha256")])
        return digest(values)
    def save_source_selection(self,index,expected,content_sha256,exclude_names,manual_disabled):
        if not isinstance(exclude_names,list) or len(exclude_names)>64:
            raise Fault(400,"Не более 64 исключений на подписку")
        if any(not isinstance(x,str) or not x.strip() or len(x)>120 or label(x)!=x.strip() or not match_text(x.strip()) for x in exclude_names):
            raise Fault(400,"Исключение — непустой текст до 120 символов")
        terms=list(dict.fromkeys(x.strip() for x in exclude_names))
        if not isinstance(manual_disabled,list) or len(manual_disabled)>256 or any(not isinstance(x,str) or not re.fullmatch(r"[a-f0-9]{64}",x) for x in manual_disabled):
            raise Fault(400,"Некорректный выбор узлов")
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building": raise Fault(409,"Дождитесь окончания операции")
            if not isinstance(expected,str): raise Fault(400,"Не указан источник")
            uri=self.source_at(index,expected)
            meta=self.source_meta();entry=meta.setdefault(source_id(uri),{})
            if content_sha256!=entry.get("content_sha256"):
                raise Fault(409,"Подписка обновилась: откройте выбор узлов заново")
            known={row["id"] for row in entry.get("nodes",[]) if "id" in row}
            if not set(manual_disabled)<=known:
                raise Fault(409,"Список узлов изменился, обновите страницу")
            # Retain unchecked entries currently missing from the subscription.
            disabled=(set(entry.get("manual_disabled",[]))-known)|set(manual_disabled)
            if len(disabled)>2048:
                raise Fault(400,"Слишком много сохранённых ручных исключений")
            entry.update(exclude_names=terms,manual_disabled=sorted(disabled))
            atomic(self.state/"source-meta.json",meta)
    def request_source_refresh(self,index=None,expected=None,automatic=False):
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building" or (self.geo/"config-apply.request.json").exists(): raise Fault(409,"Дождитесь окончания операции")
            sources=self.sources()
            uris=[self.source_at(index,expected)] if index is not None else (self.due_sources(time.time()) if automatic else sources)
            if not uris:return
            if not automatic:
                now=time.monotonic()
                if self.last_manual_refresh is not None and now-self.last_manual_refresh<30:
                    raise Fault(429,"Повторное обновление подписок доступно через 30 секунд","subscription_cooldown")
                self.last_manual_refresh=now
            initial=self.source_content_hash(sources)
            self.job={"state":"building","message":"Загрузка подписок","kind":"sources"}
            def run():
                errors=[]
                for uri in uris:
                    try:self.inspect_source(uri)
                    except (Fault,ValueError,OSError,TypeError,G["UpdateError"]):
                        errors.append(sources.index(uri)+1)
                with self.lock:
                    missing=[i for i,u in enumerate(sources,1) if self.cached_source(u) is None and u.startswith("https://")]
                    changed=initial!=self.source_content_hash(sources)
                    message=f"Обновлено: {len(uris)-len(errors)}/{len(uris)}."
                    if errors:message+=" Ошибка источников: "+", ".join(map(str,errors))+". Последние успешные снимки сохранены."
                    if missing:message+=" Нет сохранённых узлов: "+", ".join(map(str,missing))+"."
                    self.job={"state":"failed" if len(errors)==len(uris) else "ready", "kind":"sources",
                        "message":message+" Активный Xray не изменён.","failed_sources":errors}
                    # Scheduled refresh may rebuild changed snapshots, but never
                    # silently replace an old pool when a source has no cache.
                    if automatic and self.managed and changed and not missing and not self.router_tx():
                        try:self.request_build("nodes")
                        except Fault:pass
            threading.Thread(target=run,daemon=True).start()
    def due_sources(self,now):
        settings=self.source_settings()
        if not settings["auto_update"]:return []
        meta=self.source_meta();due=[]
        for uri in self.sources():
            entry=meta.get(source_id(uri),{})
            checked=entry.get("checked_epoch",0)
            stale=entry.get("catalog_revision")!=CATALOG_REVISION or not entry.get("cache_sha256")
            interval=SOURCE_RETRY if entry.get("error") or stale else settings["interval_seconds"]
            if not checked or now<checked-300 or now-checked>=interval:due.append(uri)
        return due
    def source_refresh_due(self,now):
        return self.job["state"]!="building" and not self.router_tx() and bool(self.due_sources(now))
    def source_scheduler(self):
        # On upgrade, refresh legacy catalogs promptly even if the daily cycle
        # has already run. Respect disabled auto-update; retry failures slowly.
        time.sleep(2)
        while True:
            try:
                with self.lock:
                    running=read(self.geo/"status.json",{})
                    if self.source_refresh_due(time.time()) and (not self.managed or (running.get("core_ready") and running.get("state")=="running")):
                        self.request_source_refresh(automatic=True)
            except (Fault,OSError,ValueError,TypeError,KeyError):pass
            time.sleep(30)
    def saved(self):
        record=read(self.state/"latest.json")
        if not record: return None
        name=record.get("release","")
        if not RELEASE.fullmatch(name) or not (self.releases/name).is_dir(): return None
        return record
    def effective_config(self,geo):
        ref=geo.get("managed_config")
        if ref is None: return self.config
        return G["managed_path"](self.geo,ref)

    def active_nodes(self):
        with self.lock:
            latest=self.saved()
            geo=read(self.geo/"status.json",{})
            try: data=config_summary(self.effective_config(geo))
            except (OSError,ValueError,TypeError,G["UpdateError"]):
                data={"sha256":None,"nodes":[],"rules":None,"mode":self.mode,"strategy":None}
            data["managed"]=bool(geo.get("managed_config"))
            data["active_release"]=(geo.get("managed_config") or {}).get("release")
            data["file_sha256"]=data["sha256"]
            data["sha256"]=geo.get("config_sha256")
            data["file_matches_core"]=bool(geo.get("core_ready") and data["sha256"] and data["sha256"]==data["file_sha256"])
            if not data["file_matches_core"]:
                data["nodes"]=[];data["rules"]=None
            active_inventory=read(self.state/"active-inventory.json",{})
            mapping={}
            ref=geo.get("managed_config") or {}
            if ref.get("sha256")==data["sha256"] and data["sha256"]:
                mapping={n["tag"]:n for n in ref.get("nodes",[])}
            elif active_inventory.get("config_sha256")==data["sha256"]:
                mapping={n["tag"]:n for n in active_inventory.get("nodes",[])}
            elif latest and data["sha256"] in (latest.get("config_sha256"),latest.get("socks_config_sha256")):
                mapping={n["tag"]:n for n in latest.get("node_inventory",[])}
            # Recover names from exact connection parameters for older configs.
            # Never guess from node number or an ambiguous match.
            matches={}
            meta=self.source_meta()
            for uri in self.sources():
                entry=meta.get(source_id(uri),{})
                for row in entry.get("nodes",[]):
                    k=row.get("outbound_sha256")
                    if k: matches.setdefault(k,set()).add((row["name"],entry.get("name") or uri_host(uri) or "Источник"))
            for n in data["nodes"]:
                k=n.pop("outbound_sha256")
                if n["tag"] in mapping: n.update(name=mapping[n["tag"]]["name"],source=mapping[n["tag"]]["source"])
                elif len(matches.get(k,()))==1:
                    n["name"],n["source"]=next(iter(matches[k]))
            enabled=geo.get("metrics_enabled") is True and geo.get("core_ready") is True and data["file_matches_core"]
            tags=[n["tag"] for n in data["nodes"]]
            balancer_enabled=bool(data.get("balancer_api") and data["file_matches_core"] and data.get("strategy"))
        observations=read_observations(tags) if enabled and tags else None
        balance=read_balancer(tags,data["mode"]) if balancer_enabled and tags else None
        # Do not publish old node labels with measurements from a new core.
        after=read(self.geo/"status.json",{})
        if after.get("config_sha256")!=data["sha256"] or not after.get("core_ready"):
            data["nodes"]=[];data["file_matches_core"]=False;observations=None;balance=None
        data["metrics_status"]="available" if observations is not None else "unavailable" if enabled else "disabled"
        data["metrics_read_at"]=G["stamp"]() if observations is not None else None
        data["balancer_status"]="available" if balance is not None else "unavailable" if balancer_enabled else "disabled"
        data["balancer_read_at"]=G["stamp"]() if balance is not None else None
        data["balancer_selection"]=balance
        for n in data["nodes"]:
            n["observation"]=(observations or {}).get(n["tag"],{"status":"pending" if observations is not None else "unknown","delay_ms":None})
        return data
    def startup_version(self):
        with self.lock:
            marker=self.state/"software-version.json"
            if read(marker,{}).get("version")!=VERSION:
                if (self.state/"confirmed-plan.json").exists():
                    (self.state/"router-observed.json").unlink(missing_ok=True)
                    atomic(self.state/"upgrade-pending.json",{"version":VERSION})
                atomic(marker,{"version":VERSION})

    def traffic_source(self):
        # Resolve numbered tags to immutable endpoint identities; tag numbers
        # can be reassigned after subscription updates.
        try: geo=read(self.geo/"status.json",{})
        except G["UpdateError"] as e: raise ValueError("status unavailable") from e
        if not geo.get("core_ready") or not geo.get("core_instance"):
            raise ValueError("core not ready")
        try: path=self.effective_config(geo)
        except G["UpdateError"] as e: raise ValueError("config unavailable") from e
        if hashfile(path)!=geo.get("config_sha256"): raise ValueError("config mismatch")
        try: cfg=read(path)
        except G["UpdateError"] as e: raise ValueError("config unavailable") from e
        tags={};labels={}
        inventory={n["tag"]:n.get("name") for n in (geo.get("managed_config") or {}).get("nodes",[])}
        for n in cfg["outbounds"]:
            tag=n.get("tag")
            if tag in ("direct","block"): key=tag
            elif n.get("protocol") in ("vless","hysteria"):
                key="node-"+outbound_digest(n)
            else: continue
            tags[tag]=key
            labels[key]={"tag":tag,"name":inventory.get(tag) or tag}
        return (geo["core_instance"],geo["config_sha256"]),tags,labels

    def current(self):
        data=self.active_nodes()
        with self.lock:
            latest=self.saved()
            draft=self.policy()
            sources=self.sources()
            geo=read(self.geo/"status.json",{})
            confirmed=read(self.state/"confirmed-plan.json")
            try:
                view=settings_view(self.state);settings_error=None
            except (OSError,ValueError,TypeError,G["UpdateError"]):
                view=read(DEFAULT);settings_error="Файл настроек некорректен; показаны значения по умолчанию"
            ref=geo.get("managed_config") or {}
            sources_match=bool(data["file_matches_core"] and ref.get("sources_sha256")==digest(sources) and ref.get("source_content_sha256")==self.source_content_hash(sources))
            active_policy=self.active_policy()
            xray_matches=bool(data["file_matches_core"] and ref.get("router")==self.router and
                (xray_policy_digest(active_policy,self.mode)==xray_policy_digest(draft,self.mode) if active_policy is not None else ref.get("policy_sha256")==digest(draft)))
            active_matches=sources_match and xray_matches
            desired_plan=self.router_plan(draft)
            router_item=self.router_saved();router_tx=self.router_tx()
            router_current=self.router_candidate_current(router_item)
            router_matches=bool(confirmed and confirmed.get("generation")==desired_plan["generation"] and confirmed.get("router")==self.router)
            if router_item:
                router_item={**router_item,"current":router_current,"needs_xray":self.router_needs_xray(router_item)}
            resume=None
            if confirmed and router_matches and not router_tx and geo.get("core_ready") and active_matches and enabled_plan(confirmed):
                resume=scripts(confirmed,confirmed).get("router-enable.rsc")
            return {"version":VERSION,"rollback_command":rollback_command(),"cleanup_command":cleanup_command(),"upgrade_pending":bool(read(self.state/"upgrade-pending.json")),"resume_command":resume,"geo":geo,"active":data,"policy":draft,"locals":LOCAL_DEFAULTS,
                "managed_apply":self.managed,"active_matches_settings":active_matches,"active_sources_match":sources_match,"xray_matches_settings":xray_matches,"has_active_policy":active_policy is not None,"router_matches_settings":router_matches,"router_desired_generation":desired_plan["generation"],"router_candidate":router_item,"router_transaction":router_tx,"mode":self.mode,"router_target":self.router,
                "sources":source_summary(sources,self.source_meta()),"source_settings":self.source_settings(),"settings":view,"settings_error":settings_error,
                "draft_matches_latest":self.latest_matches_settings(latest),
                "settings_editable":"XGW_GEO_SETTINGS" not in os.environ,
                "job":dict(self.job),"operations":dict(self.operations),"latest":latest,
                "confirmed": confirmed.get("generation") if confirmed else None,
                "confirmed_is_manual":True,"confirmed_service":confirmed.get("service") if confirmed else None, "router_status":read(self.state/"router-observed.json"),"router_devices":read(self.state/"lan-devices.json"),"router_commands":{"disable":render_target(prepare_rsc(),self.router),"status":render_target(status_rsc(),self.router),"devices":render_target(devices_rsc(),self.router),"bootstrap_check":render_target(bootstrap_check_rsc(),self.router),"bootstrap":render_target(bootstrap_rsc(),self.router),"bootstrap_verify":render_target(bootstrap_check_rsc(2),self.router)},"disk_free":shutil.disk_usage(self.state).free,
                "draft_hash":hashlib.sha256(json.dumps(draft,sort_keys=True,ensure_ascii=False).encode()).hexdigest()}
    def parse_router_status(self,text):
        if not isinstance(text,str) or len(text)>MAX_BODY: raise Fault(400,"Некорректный отчёт")
        lines=[line.strip() for line in text.splitlines()]
        flags=[l.split("|",1)[1] for l in lines if l.startswith("XGW-STATUS|")]
        if len(flags)!=1 or flags[0] not in ("true","false") or lines.count("XGW-END")!=1:
            raise Fault(400,"Скопируйте вывод команды от XGW-STATUS до XGW-END")
        begin=lines.index("XGW-STATUS|"+flags[0]);end=lines.index("XGW-END")
        if begin>=end:raise Fault(400,"Нарушен порядок отчёта RouterOS")
        ips=set();skipped=0
        for line in lines[begin+1:end]:
            if line.startswith("XGW-CLIENT|"):
                value=line.split("|",1)[1].split(":",1)[0].strip()
                try:ips.add(str(ipaddress.IPv4Address(value)))
                except ValueError:skipped+=1
            elif line.startswith("XGW-SKIPPED|"):
                count=line.split("|",1)[1]
                if not re.fullmatch(r"[0-9]{1,6}",count):raise Fault(400,"Некорректный счётчик отчёта")
                skipped+=int(count)
        if len(ips)>2048: raise Fault(400,"Слишком большой отчёт")
        return {"received_at":G["stamp"](),"gate_enabled":flags[0]=="false",
                "clients":sorted(ips,key=ipaddress.IPv4Address),"truncated":"XGW-TRUNCATED" in lines[begin+1:end],
                "skipped_clients":skipped}
    def record_router_status(self,text):
        with self.lock:
            report=self.parse_router_status(text)
            atomic(self.state/"router-observed.json",report)
            confirmed=read(self.state/"confirmed-plan.json")
            if confirmed and report["gate_enabled"]==enabled_plan(confirmed):
                (self.state/"upgrade-pending.json").unlink(missing_ok=True)
    def wizard_report(self,text,name,step,enabled):
        observed=self.parse_router_status(text)
        lines=[l.strip() for l in text.splitlines()]
        expected=f"XGW-WIZARD|{name}|{step}|OK"
        if ([l for l in lines if l.startswith("XGW-WIZARD|")]!=[expected] or
            lines.count("XGW-WIZARD-END")!=1 or any(l.startswith("XGW-WIZARD-ERROR|") for l in lines) or
            not (lines.index("XGW-END")<lines.index(expected)<lines.index("XGW-WIZARD-END")) or
            observed["gate_enabled"]!=enabled):
            raise Fault(400,"Отчёт не соответствует текущему шагу, плану или состоянию gate")
        return observed
    def record_devices(self,text):
        if not isinstance(text,str) or len(text)>MAX_BODY:
            raise Fault(400,"Некорректный список устройств")
        lines=[l.strip() for l in text.splitlines()]
        begin,end="XGW-DEVICES-BEGIN","XGW-DEVICES-END"
        if lines.count(begin)!=1 or lines.count(end)!=1 or lines.index(begin)>lines.index(end):
            raise Fault(400,"Вставьте полный вывод от XGW-DEVICES-BEGIN до XGW-DEVICES-END")
        # WinBox inserts newlines at the terminal width when copying. Join
        # only continuation fragments of the encoded record formats. The
        # next record/marker terminates the current record, even when a
        # base64 field happened to end on a valid four-character boundary.
        records=[]
        encoded=False
        for line in lines[lines.index(begin)+1:lines.index(end)]:
            if not line: continue
            if line.startswith("XGW-DEVICE|"):
                records.append(line)
                encoded=line.startswith(("XGW-DEVICE|DHCP-S|","XGW-DEVICE|DHCP-D|","XGW-DEVICE|ARP-V2|"))
            elif line=="XGW-DEVICES-TRUNCATED":
                encoded=False
            elif encoded:
                if not re.fullmatch(r"[A-Za-z0-9+/=|:.]+",line):
                    raise Fault(400,"Некорректный перенос строки в списке устройств")
                records[-1]+=line
                if len(records[-1])>1024: raise Fault(400,"Слишком длинная запись устройства")
        rows={};count=0
        for line in records:
            count+=1
            if count>512: raise Fault(400,"Слишком большой список устройств")
            parts=line.split("|",4)
            if len(parts)!=5 or parts[1] not in ("DHCP","ARP","DHCP-D","DHCP-S","ARP-V2"):
                raise Fault(400,"Некорректная запись устройства")
            _,kind,ip,mac,details=parts
            source="DHCP" if kind.startswith("DHCP") else "ARP"
            assignment={"DHCP-D":"dynamic","DHCP-S":"static"}.get(kind,"unknown")
            comment=""
            if kind in ("DHCP-D","DHCP-S","ARP-V2"):
                try:
                    host,comment=details.split("|",1)
                    host=base64.b64decode(host,validate=True).decode("utf-8","replace")
                    comment=base64.b64decode(comment,validate=True).decode("utf-8","replace")
                except (ValueError,binascii.Error): raise Fault(400,"Не удалось декодировать имя или комментарий: запись "+str(count))
            else: host=details
            try: addr=ipaddress.IPv4Address(ip)
            except ValueError: raise Fault(400,"Неверный IPv4 устройства")
            if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_reserved or addr.is_link_local:
                continue
            mac=mac.upper()
            if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}",mac) or mac in ("00:00:00:00:00:00","FF:FF:FF:FF:FF:FF"):
                continue
            row={"ip":str(addr),"mac":mac,"name":label(host,80) or str(addr),"source":source,
                 "assignment":assignment,"comment":label(comment,240)}
            if ip not in rows or (source=="DHCP" and rows[ip]["source"]!="DHCP"):
                if ip in rows and rows[ip]["mac"]==mac and not row["comment"]:row["comment"]=rows[ip].get("comment","")
                rows[ip]=row
            elif rows[ip]["mac"]==mac and not rows[ip]["comment"] and row["comment"]: rows[ip]["comment"]=row["comment"]
        report={"received_at":G["stamp"](),"devices":sorted(rows.values(),key=lambda d:ipaddress.IPv4Address(d["ip"])),
                "truncated":"XGW-DEVICES-TRUNCATED" in lines}
        with self.lock:
            atomic(self.state/"lan-devices.json",report)
        return report
    def save_policy(self,p):
        if not isinstance(p,dict): raise Fault(400,"Ожидался объект политики")
        try:
            p=editable_policy(p)
            if len(json.dumps(p,ensure_ascii=False,indent=2).encode())>MAX_BODY:raise PolicyError("policy snapshot too large")
        except (PolicyError,TypeError,ValueError):
            raise Fault(400,"Политика содержит неверные поля, CIDR или перекрывающиеся профили")
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building": raise Fault(409,"Дождитесь окончания сборки")
            atomic(self.state/"policy.json",p)
    def save_sources(self,text="",mode="replace",index=None,name=None,expected=None):
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building": raise Fault(409,"Дождитесь окончания операции")
            meta=self.source_meta()
            if mode=="replace": lines=list(dict.fromkeys(safe_sources(text)))
            elif mode=="append": lines=list(dict.fromkeys([*self.sources(),*safe_sources(text)]))
            elif mode=="remove":
                lines=self.sources();self.source_at(index,expected);del lines[index-1]
            elif mode=="edit":
                lines=self.sources();old=self.source_at(index,expected)
                new=safe_sources(text)
                if len(new)!=1 or (new[0]!=old and new[0] in lines): raise Fault(400,"Требуется одна уникальная ссылка")
                if not isinstance(name,str) or len(name)>120 or label(name)!=name.strip(): raise Fault(400,"Некорректное название")
                lines[index-1]=new[0];key=source_id(new[0])
                # Preserve preferences, not stale downloaded inventory.
                if new[0]!=old:
                    meta[key]=source_selection(meta.get(source_id(old),{}))
                meta.setdefault(key,{})["name"]=name.strip()
            else: raise Fault(400,"Неверная операция")
            if len(lines)>MAX_SOURCES: raise Fault(400,"Слишком много источников")
            if mode=="append" and name is not None:
                new=safe_sources(text)
                if len(new)!=1 or not isinstance(name,str) or len(name)>120 or label(name)!=name.strip():
                    raise Fault(400,"Название задаётся для одной ссылки")
                meta.setdefault(source_id(new[0]),{})["name"]=name.strip()
            atomic(self.state/"sources.json",lines)
            meta={k:v for k,v in meta.items() if k in {source_id(u) for u in lines}}
            atomic(self.state/"source-meta.json",meta)
            self.prune_cache(meta)
            return source_summary(lines,meta)
    def save_settings(self,data):
        if "XGW_GEO_SETTINGS" in os.environ: raise Fault(409,"Источник настроек задан окружением")
        if not isinstance(data,dict): raise Fault(400,"Неверные настройки")
        with self.lock:
            fd,temp=tempfile.mkstemp(prefix=".geo-check-",dir=self.state)
            os.close(fd)
            p=Path(temp)
            try:
                atomic(p,data)
                try: G["settings"](p,DEFAULT)
                except (G["UpdateError"],ValueError,TypeError,OSError): raise Fault(400,"Неверный URL, checksum, тестовый тег или интервал")
                atomic(self.state/"geo-settings.json",data)
            finally: p.unlink(missing_ok=True)
    def refresh(self):
        # Manager performs locking, download and activation, not HTTP threads.
        if not self.geo.is_dir(): raise Fault(409,"Geo-менеджер недоступен")
        (self.geo/"refresh.request").touch(mode=0o600)
    def router_plan(self,policy):
        return configured_plan(policy,self.router) if self.router is not None else make_plan(policy)
    def active_policy(self):
        # A committed snapshot belongs to the running core, not the current draft.
        geo=read(self.geo/"status.json",{});ref=geo.get("managed_config") or {}
        if not geo.get("core_ready") or geo.get("state")!="running" or geo.get("config_sha256")!=ref.get("sha256") or not ref.get("sha256"):return None
        p=ref.get("policy_snapshot")
        if p is None and RELEASE.fullmatch(str(ref.get("release",""))):
            p=read(self.releases/ref["release"]/"policy.snapshot.json")
        if not isinstance(p,dict) or digest(p)!=ref.get("policy_sha256"):return None
        return editable_policy(p)
    def active_pool(self):
        geo=read(self.geo/"status.json",{});ref=geo.get("managed_config") or {}
        if not self.active_policy() or not ref.get("sha256"):raise Fault(409,"Сначала подтвердите начальную конфигурацию Xray")
        cfg=read(self.effective_config(geo));nodes=[n for n in cfg["outbounds"] if n.get("protocol") in ("vless","hysteria")]
        if {n["tag"] for n in nodes}!={n["tag"] for n in ref.get("nodes",[])}:raise Fault(409,"Активный пул не подтверждён")
        return {"nodes":nodes,"inventory":ref["nodes"],"sources_sha256":ref["sources_sha256"],"source_content_sha256":ref["source_content_sha256"],"sha256":ref["sha256"]}
    def router_tx(self):return read(self.state/"router-transaction.json")
    def no_router_tx(self):
        if self.router_tx():raise Fault(409,"Завершите или отмените начатую настройку RouterOS","router_transaction_active")
    def pin_confirmed(self,policy,confirmed):
        if self.mode!="tproxy":return policy
        if not confirmed or confirmed.get("schema") not in (4,5) or confirmed.get("router")!=self.router:
            raise Fault(409,"Сначала подтвердите начальную конфигурацию RouterOS","router_bootstrap_required")
        validate_plan(confirmed)
        if self.router_plan(policy)["generation"]==confirmed["generation"]:return policy
        # A router-only change (e.g. enable another unprofiled client) can
        # leave the running Xray policy snapshot with the old LAN scope.
        old=policy
        policy=replace_fields(policy,{"local_bypass":confirmed["local_networks"]+[n for n in policy["local_bypass"] if ":" in n],"service":confirmed["service"]},ROUTER_KEYS)
        if xray_policy_digest(old,self.mode)!=xray_policy_digest(policy,self.mode):
            raise Fault(409,"Отличаются связанные правила Xray и RouterOS; завершите настройку RouterOS","router_sync_required")
        return editable_policy(policy)
    def set_job(self,info,operation_id=None):
        """Keep request-bound progress even if an automatic refresh starts next."""
        with self.lock:
            self.job=dict(info)
            if operation_id:
                previous=self.operations.get(operation_id,{})
                self.job.update(operation_id=operation_id,scope=previous.get("scope",info.get("scope")),updated_at=G["stamp"]())
                self.operations[operation_id]=dict(self.job)
                while len(self.operations)>16:
                    del self.operations[next(iter(self.operations))]
    def request_build(self,scope="full"):
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building" or (self.geo/"config-apply.request.json").exists(): raise Fault(409,"Сборка уже выполняется")
            if scope not in ("full","nodes","balance","routing","xray"):raise Fault(400,"Неизвестный контур сборки")
            draft=self.policy();policy=draft;sources=self.sources();pool=None
            previous=read(self.state/"confirmed-plan.json")
            if scope!="full":
                active=self.active_policy()
                if active is None:
                    raise Fault(409,"Сначала завершите начальную настройку Xray и RouterOS","bootstrap_required")
                active=self.pin_confirmed(active,previous)
                if scope=="nodes":policy=active
                elif scope=="balance":policy=replace_fields(active,draft,BALANCE_KEYS);pool=self.active_pool()
                elif scope=="routing":policy=replace_fields(active,draft,ROUTING_KEYS);pool=self.active_pool()
                else:policy=replace_fields(active,draft,BALANCE_KEYS+ROUTING_KEYS)
                try:policy=editable_policy(policy)
                except PolicyError:raise Fault(409,"Изменение профилей связано с назначениями клиентов; используйте совместную настройку RouterOS") from None
                if self.mode=="tproxy" and self.router_plan(policy)["generation"]!=previous["generation"]:
                    raise Fault(409,"Изменения затрагивают RouterOS; сформируйте его команды отдельно")
            operation_id=secrets.token_hex(16)
            if not sources and pool is None:
                self.set_job({"state":"failed","scope":scope,"message":"Нет источников. Предыдущий Xray оставлен без изменений."},operation_id)
                return operation_id
            self.set_job({"state":"building","scope":scope,"message":"Сборка Xray из локальных данных","kind":"xray"},operation_id)
            threading.Thread(target=self.build,args=(policy,sources,previous,self.managed,scope,pool,None,operation_id),daemon=True).start()
            return operation_id
    def build(self,policy,sources,previous,auto_apply=False,scope="full",pool=None,router_release=None,operation_id=None):
        name="release-"+secrets.token_hex(16)
        tmp=Path(tempfile.mkdtemp(prefix=".build-",dir=self.releases))
        release=tmp/"result"
        published=False
        try:
            atomic(tmp/"policy.json",policy)
            eligible=[];inventory=[];seen=set();excluded=0;duplicates=0;source_warnings=[]
            plan=self.router_plan(policy)
            if previous:
                validate_plan(previous)
                if previous.get("router")!=self.router:raise Fault(409,"Цель RouterOS изменилась","router_target_changed")
            if pool is None:
                for i,source in enumerate(sources,1):
                    rows=self.cached_source(source)
                    if rows is None and not source.startswith("https://"):rows=self.inspect_source(source)
                    if rows is None:source_warnings.append({"index":i,"state":"missing"});continue
                    if self.source_meta().get(source_id(source),{}).get("error"):source_warnings.append({"index":i,"state":"cached"})
                    for uri,row,source_name in rows:
                        if not row["eligible"]:excluded+=1;continue
                        if uri in seen:duplicates+=1;continue
                        seen.add(uri);eligible.append(uri)
                        inventory.append({**row,"source":source_name,"tag":f"node-{len(eligible)}"})
                if any(w["state"]=="missing" for w in source_warnings):auto_apply=False
                if not eligible:raise Fault(400,"Нет сохранённых подходящих узлов. Обновите подписки или проверьте фильтры.","no_cached_nodes")
                if len(eligible)>64:raise Fault(400,"Найдено более 64 подходящих узлов; уменьшите список подписок.")
                nodes=[GEN["link_to_outbound"](uri,i) for i,uri in enumerate(eligible,1)]
                source_hashes={"sources_sha256":digest(sources),"source_content_sha256":self.source_content_hash(sources)}
            else:
                nodes=pool["nodes"];inventory=pool["inventory"]
                source_hashes={k:pool[k] for k in ("sources_sha256","source_content_sha256")}
            release.mkdir(mode=0o700)
            for mode in ("tproxy","socks"):
                atomic(release/("config-"+mode+".json"),GEN["build_from_nodes"](nodes,policy,mode))
            if scope=="full":
                for filename,content in scripts(plan,previous).items():(release/filename).write_text(content,encoding="utf-8")
            plan["config_sha256"]=hashfile(release/"config-tproxy.json")
            atomic(release/"router-plan.json",plan)
            atomic(release/"policy.snapshot.json",policy)
            before=read(self.geo/"status.json",{})
            generation=before.get("active")
            if not before.get("core_ready") or before.get("state")!="running" or not generation:
                raise Fault(409,"Дождитесь готовности Xray и окончания обновления Geo")
            assets=G["asset_dir"](self.geo,generation,G["BUILTIN"])
            env={**os.environ,"XRAY_LOCATION_ASSET":str(assets)}
            code=0
            for filename in ("config-tproxy.json","config-socks.json"):
                code=subprocess.run(["xray","run","-test","-config",str(release/filename)],
                    env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90).returncode
                if code: break
            after=read(self.geo/"status.json",{})
            if after.get("active")!=generation or after.get("state")!="running":
                raise Fault(409,"Geo-базы изменились во время проверки: повторите сборку")
            if code: raise Fault(400,"Xray отклонил конфигурацию: проверьте названия Geo-категорий и правила")
            plan=read(release/"router-plan.json")
            summary=config_summary(release/"config-tproxy.json")
            metadata={"release":name,"validated_at":G["stamp"](),"geo_generation":generation,
                "geo_hashes":{k:v.get("sha256") for k,v in after.get("files",{}).items()},
                "config_sha256":summary["sha256"],"socks_config_sha256":hashfile(release/"config-socks.json"),"nodes":len(summary["nodes"]),
                "router_generation":plan["generation"],"router_changes":(release/"router-policy.rsc").exists(),
                "files":sorted(f.name for f in release.iterdir() if f.name in FILES),
                "local_networks":plan["local_networks"],"direct_networks":plan["direct_networks"],
                "notes":plan["notes"],"target":plan["target"],"router":plan.get("router"),"client":plan["client"],"service":plan.get("service"),"node_inventory":inventory,"excluded_nodes":excluded,"duplicate_nodes":duplicates,
                "source_warnings":source_warnings,"policy_sha256":plan["policy_sha256"],"xray_policy_sha256":xray_policy_digest(policy,self.mode),
                "scope":scope,"router_release":router_release,"operation_id":operation_id,"baseline_sha256":before.get("config_sha256"),**source_hashes}
            os.rename(release,self.releases/name)
            with self.lock:
                atomic(self.state/"latest.json",metadata)
                published=True
                self.set_job({"state":"building","message":"Кандидат проверен Xray.","release":name},operation_id)
                self.prune(name)
            if auto_apply:
                # No RouterOS change without manual confirmation. In SOCKS
                # mode the LAN plan is not used at all.
                if scope=="router": self.apply_latest(metadata,True)
                elif self.mode=="tproxy" and (not previous or previous.get("schema") not in (4,5) or plan["generation"]!=previous.get("generation")):
                    self.set_job({"state":"ready","applied":False,"message":"Кандидат готов. Сначала подготовьте RouterOS и подтвердите применение.","release":name,"router_pending":True},operation_id)
                else: self.apply_latest(metadata)
            else:
                self.set_job({"state":"ready","applied":False,"release":name,"message":("Кандидат проверен Xray. Некоторые подписки без кэша; проверьте предупреждения и примените вручную."
                        if any(w["state"]=="missing" for w in source_warnings) else "Кандидат проверен Xray. Не применён.")},operation_id)
        except (Fault,subprocess.TimeoutExpired,OSError,ValueError,TypeError,KeyError,G["UpdateError"],GEN["Invalid"]):
            e=sys.exc_info()[1]
            message=e.msg if isinstance(e,Fault) else "Сборка или проверка завершилась ошибкой"
            self.set_job({"state":"failed","error_code":e.code if isinstance(e,Fault) else "build_failed","message":message+". Рабочий конфиг не заменён, если переключение не подтверждено."},operation_id)
        finally:
            shutil.rmtree(tmp,ignore_errors=True)
            if not published: shutil.rmtree(self.releases/name,ignore_errors=True)
    def latest_matches_settings(self,item):
        if not item or item.get("router")!=self.router:return False
        scope=item.get("scope","full")
        if scope=="full":
            return (item.get("policy_sha256")==digest(self.policy()) and item.get("sources_sha256")==digest(self.sources()) and item.get("source_content_sha256")==self.source_content_hash(self.sources()))
        geo=read(self.geo/"status.json",{})
        if item.get("baseline_sha256")!=geo.get("config_sha256"):return False
        if scope=="router":
            tx=self.router_tx()
            return bool(tx and tx.get("release")==item.get("router_release") and tx.get("phase")=="prepared")
        try:
            if self.router_tx():return False
            active=self.active_policy()
            if active is None:return False
            active=self.pin_confirmed(active,read(self.state/"confirmed-plan.json"))
            desired=self.policy()
            keys=BALANCE_KEYS if scope=="balance" else ROUTING_KEYS if scope=="routing" else BALANCE_KEYS+ROUTING_KEYS if scope=="xray" else ()
            policy=editable_policy(replace_fields(active,desired,keys))
            if item.get("policy_sha256")!=digest(policy):return False
            if scope in ("nodes","xray"):
                return (item.get("sources_sha256")==digest(self.sources()) and item.get("source_content_sha256")==self.source_content_hash(self.sources()))
            ref=geo.get("managed_config") or {}
            return all(item.get(k)==ref.get(k) for k in ("sources_sha256","source_content_sha256"))
        except (Fault,ValueError,TypeError,KeyError):return False
    def router_saved(self):
        item=read(self.state/"router-latest.json")
        if item and RELEASE.fullmatch(str(item.get("release",""))) and (self.releases/item["release"]).is_dir():return item
        return None
    def router_candidate_policy(self,item):
        desired=read(self.releases/item["release"]/"policy.snapshot.json")
        if digest(desired)!=item["policy_sha256"]:raise Fault(409,"Снимок RouterOS изменился")
        active=self.active_policy()
        if active is None:return desired
        policy=replace_fields(active,desired,ROUTER_KEYS)
        try:return editable_policy(policy)
        except PolicyError:
            # New/renamed profile referenced by a LAN device: explicit joint update.
            return editable_policy(replace_fields(policy,desired,ROUTING_KEYS))
    def router_needs_xray(self,item):
        active=self.active_policy()
        return active is None or xray_policy_digest(active,self.mode)!=xray_policy_digest(self.router_candidate_policy(item),self.mode)
    def stage_router(self):
        with self.lock:
            self.no_router_tx()
            if self.mode!="tproxy":raise Fault(400,"В режиме SOCKS RouterOS не требуется")
            if self.job["state"]=="building" or (self.geo/"config-apply.request.json").exists():raise Fault(409,"Дождитесь окончания операции")
            policy=self.policy();plan=self.router_plan(policy);previous=read(self.state/"confirmed-plan.json")
            if previous and previous.get("router")!=self.router:raise Fault(409,"Цель RouterOS изменилась")
            name="release-"+secrets.token_hex(16)
            tmp=Path(tempfile.mkdtemp(prefix=".build-",dir=self.releases))
            try:
                rsc=scripts(plan,previous)
                for filename,content in rsc.items():(tmp/filename).write_text(content,encoding="utf-8")
                atomic(tmp/"router-plan.json",plan);atomic(tmp/"policy.snapshot.json",policy)
                item={"release":name,"generation":plan["generation"],"previous_generation":previous.get("generation") if previous else None,
                    "router":self.router,"policy_sha256":digest(policy),"router_fields_sha256":digest({k:policy[k] for k in ROUTER_KEYS}),
                    "files":sorted([*rsc,"router-plan.json"]),"router_changes":"router-policy.rsc" in rsc,"service":plan.get("service"),"local_networks":plan["local_networks"]}
                os.rename(tmp,self.releases/name);atomic(self.state/"router-latest.json",item)
                self.prune(name)
            finally:shutil.rmtree(tmp,ignore_errors=True)
            return item
    def router_candidate_current(self,item):
        if not item or item.get("router")!=self.router:return False
        policy=self.policy();previous=read(self.state/"confirmed-plan.json")
        # If new profile assignments also need new rule definitions, do not
        # silently apply an obsolete draft of those definitions.
        active=self.active_policy()
        if active is not None:
            try:editable_policy(replace_fields(active,policy,ROUTER_KEYS))
            except PolicyError:
                saved=read(self.releases/item["release"]/"policy.snapshot.json")
                if any(saved.get(k)!=policy.get(k) for k in ROUTING_KEYS):return False
        return (item.get("generation")==self.router_plan(policy)["generation"] and item.get("router_fields_sha256")==digest({k:policy[k] for k in ROUTER_KEYS}) and item.get("previous_generation")== (previous.get("generation") if previous else None))
    def begin_router(self,name):
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building" or (self.geo/"config-apply.request.json").exists():raise Fault(409,"Дождитесь окончания операции")
            item=self.router_saved()
            if not self.router_candidate_current(item) or name!=item["release"]:raise Fault(409,"Сформируйте актуальные команды RouterOS")
            atomic(self.state/"router-transaction.json",{"release":name,"phase":"started","generation":item["generation"]})
    def router_prepared(self,name,report=None):
        with self.lock:
            tx=self.router_tx();item=self.router_saved()
            if self.job["state"]=="building" or not tx or tx.get("release")!=name or not item or item.get("release")!=name or tx.get("phase") not in ("started","prepared"):
                raise Fault(409,"Нет начатой настройки RouterOS")
            if not self.router_candidate_current(item):raise Fault(409,"Черновик RouterOS изменился; отмените настройку и сформируйте заново")
            if report is not None:self.wizard_report(report,name,6,False)
            policy=self.router_candidate_policy(item);active=self.active_policy()
            if self.router_plan(policy)["generation"]!=item["generation"]:raise Fault(409,"План RouterOS не соответствует связанному Xray")
            if active is not None and not self.router_needs_xray(item):
                atomic(self.state/"router-transaction.json",{**tx,"phase":"ready"})
                return
            pool=self.active_pool() if active is not None else None
            atomic(self.state/"router-transaction.json",{**tx,"phase":"prepared"})
            previous=read(self.state/"confirmed-plan.json")
            self.job={"state":"building","kind":"xray","message":"Проверка связанных правил Xray"}
            threading.Thread(target=self.build,args=(policy,self.sources(),previous,self.managed,"router",pool,name),daemon=True).start()
    def confirm_router(self,name,ack,report=None):
        with self.lock:
            tx=self.router_tx();item=self.router_saved()
            if ack is not True or self.job["state"]=="building" or not tx or tx.get("phase")!="ready" or tx.get("release")!=name or not item or item.get("release")!=name:
                raise Fault(409,"Сначала завершите подготовку, проверку Xray и ручное применение RouterOS")
            current=self.router_candidate_current(item)
            if not current:
                # Idempotent after a crash between committing the confirmed
                # pointer and clearing the transaction marker.
                confirmed=read(self.state/"confirmed-plan.json",{})
                draft=self.policy()
                current=(confirmed.get("generation")==item["generation"] and confirmed.get("router")==self.router
                    and item["generation"]==self.router_plan(draft)["generation"] and item["router_fields_sha256"]==digest({k:draft[k] for k in ROUTER_KEYS}))
            if not current or self.router_needs_xray(item):raise Fault(409,"Связанные настройки изменились")
            plan=read(self.releases/name/"router-plan.json");validate_plan(plan)
            if plan.get("generation")!=item["generation"] or plan.get("router")!=self.router:raise Fault(409,"Неверный план RouterOS")
            observed=self.wizard_report(report,name,9,enabled_plan(plan)) if report is not None else None
            if observed is not None:
                geo=read(self.geo/"status.json",{})
                if not geo.get("core_ready") or geo.get("state")!="running" or self.active_policy() is None:
                    raise Fault(409,"Xray не готов; не завершайте настройку")
            atomic(self.state/"confirmed-plan.json",plan)
            if observed is not None:
                atomic(self.state/"router-observed.json",observed)
                (self.state/"upgrade-pending.json").unlink(missing_ok=True)
            else:(self.state/"router-observed.json").unlink(missing_ok=True)
            (self.state/"router-transaction.json").unlink(missing_ok=True)
    def abort_router(self,name,ack,report=None):
        with self.lock:
            tx=self.router_tx()
            if ack is not True or not tx or tx.get("release")!=name or self.job["state"]=="building" or (self.geo/"config-apply.request.json").exists():raise Fault(409,"Подтвердите отключение gate после окончания операции")
            if report is not None:self.wizard_report(report,name,5,False)
            # No claim of physical rollback: operator has disabled gate and must
            # reconcile it before any further transparent service.
            (self.state/"confirmed-plan.json").unlink(missing_ok=True)
            (self.state/"router-observed.json").unlink(missing_ok=True)
            (self.state/"router-transaction.json").unlink(missing_ok=True)
    def apply_latest(self,item,router_ack=False):
        # Serialized interprocess handoff: the supervisor performs all
        # validation/activation/rollback and publishes the matching inventory.
        geo=read(self.geo/"status.json",{})
        if not geo.get("core_ready") or geo.get("state")!="running" or not geo.get("config_sha256"):
            raise Fault(409,"Ядро не готово к переключению; повторите применение")
        field="socks_config_sha256" if self.mode=="socks" else "config_sha256"
        candidate_sha=item.get(field)
        if not isinstance(candidate_sha,str) or not re.fullmatch(r"[a-f0-9]{64}",candidate_sha):
            raise Fault(409,"Нужна новая сборка")
        req={"id":secrets.token_hex(16),"release":item["release"],"mode":self.mode,
            "sha256":candidate_sha,"expected_sha256":geo["config_sha256"],"created":time.time(),"router_ack":router_ack}
        path=self.geo/"config-apply.request.json"
        if path.exists(): raise Fault(409,"Предыдущее переключение ещё ожидает обработки")
        with self.lock:
            self.set_job({"state":"building","message":"Переключение Xray и проверка прокси…","release":item["release"]},item.get("operation_id"))
            atomic(path,req)
        # Geo manager consumes the request only between operations. A long
        # geodata download can delay processing, so keep the job serialized.
        until=time.monotonic()+930
        while time.monotonic()<until:
            current=read(self.geo/"status.json",{})
            result=current.get("config_operation",{})
            if result.get("id")==req["id"]:
                outcome=result.get("result")
                if outcome=="applied" and current.get("core_ready") and current.get("config_sha256")==candidate_sha:
                    with self.lock:
                        if item.get("scope")=="router":
                            tx=self.router_tx()
                            if tx and tx.get("release")==item.get("router_release"):
                                atomic(self.state/"router-transaction.json",{**tx,"phase":"ready"})
                        self.set_job({"state":"ready","applied":True,"message":"Конфигурация применена. Xray работает.","release":item["release"]},item.get("operation_id"))
                    return
                if outcome in ("failed","rollback-failed"):
                    self.set_job({"state":"failed","message":("Новый конфиг отклонён, предыдущий Xray сохранён." if outcome=="failed" else "Не удалось восстановить Xray; требуется диагностика."),"release":item["release"]},item.get("operation_id"))
                    return
            time.sleep(.5)
        self.set_job({"state":"failed","message":"Результат переключения не подтверждён; проверьте состояние ядра.","release":item["release"]},item.get("operation_id"))

    def request_apply(self, name, router_ack=False):
        with self.lock:
            if self.job["state"]=="building": raise Fault(409,"Дождитесь окончания операции")
            item=self.saved()
            if not item or name!=item["release"] or not self.latest_matches_settings(item):
                raise Fault(409,"Сначала соберите актуальный кандидат")
            if item.get("scope")!="router":
                self.no_router_tx()
                if item.get("scope") not in (None,"full") and router_ack is True:raise Fault(409,"Для независимого Xray подтверждение RouterOS не требуется")
            elif router_ack is not True:raise Fault(409,"Подтвердите подготовку RouterOS")
            if self.mode=="tproxy":
                previous=read(self.state/"confirmed-plan.json",{})
                if previous.get("generation")!=item["router_generation"] and router_ack is not True:
                    raise Fault(409,"Подготовьте RouterOS и подтвердите это")
            self.set_job({"state":"building","message":"Переключение Xray","release":name,"scope":item.get("scope")},item.get("operation_id"))
            def run():
                try: self.apply_latest(item,router_ack is True)
                except (Fault,OSError,ValueError,TypeError,G["UpdateError"]):
                    self.set_job({"state":"failed","message":"Не удалось начать переключение. Проверьте состояние ядра.","release":name},item.get("operation_id"))
            threading.Thread(target=run,daemon=True).start()

    def prune(self,current):
        # Up to three completed releases (active policy remains independent).
        older=sorted((p for p in self.releases.iterdir() if RELEASE.fullmatch(p.name)
                      and p.is_dir() and not p.is_symlink() and p.name!=current),
                     key=lambda p:p.stat().st_mtime,reverse=True)
        keep={current,(self.router_saved() or {}).get("release"),(self.saved() or {}).get("release"),(self.router_tx() or {}).get("release")}
        ptr=read(self.geo/"config-active.json",{})
        keep.update((ptr.get(k) or {}).get("release") for k in ("active","previous"))
        for p in older[2:]:
            if p.name not in keep:shutil.rmtree(p,ignore_errors=True)
    def download(self,name,filename):
        if RELEASE.fullmatch(name) and filename in WIZARD_FILES:
            with self.lock:
                item=self.router_saved();tx=self.router_tx()
                if not item or not tx or name!=item["release"] or name!=tx["release"]:
                    raise Fault(409,"Нет текущей настройки RouterOS")
                step=WIZARD_FILES[filename]
                plan=validate_plan(read(self.releases/name/"router-plan.json"))
                enabled=enabled_plan(plan)
                if (filename!="wizard-abort.rsc" and step in (5,6) and tx["phase"]!="started") or (step in (8,9) and tx["phase"]!="ready"):
                    raise Fault(409,"Команда не соответствует фазе настройки")
                source={5:"router-disable.rsc",6:"router-policy.rsc",8:"router-enable.rsc" if enabled else None,9:None}[step]
                if step==6 and not item["router_changes"]:source=None
                action=(self.releases/name/source).read_text(encoding="utf-8") if source else None
                status=render_target(gate_status_rsc(),self.router)
                return wizard_action_rsc(action,status,name,step,not enabled if step>=8 else True).encode()
        if not RELEASE.fullmatch(name) or filename not in FILES: raise Fault(404,"Файл не найден")
        with self.lock:
            p=self.releases/name/filename
            if not p.is_file() or p.is_symlink() or p.stat().st_size>4*1024**2: raise Fault(404,"Файл не найден")
            return p.read_bytes()
    def confirm(self,name,ack):
        with self.lock:
            self.no_router_tx()
            if ack is not True: raise Fault(400,"Требуется ручное подтверждение RouterOS")
            if self.job["state"]=="building": raise Fault(409,"Сборка выполняется")
            item=self.saved()
            if not item or name!=item["release"]: raise Fault(409,"Только последний проверенный кандидат")
            geo=read(self.geo/"status.json",{})
            if hashfile(self.effective_config(geo))!=item["config_sha256"]: raise Fault(409,"Активный конфиг Xray ещё не соответствует кандидату")
            if not geo.get("core_ready") or geo.get("state")!="running" or geo.get("config_sha256")!=item["config_sha256"]:
                raise Fault(409,"Работающий процесс Xray ещё не подтвердил новый конфиг")
            p=read(self.releases/name/"router-plan.json");validate_plan(p)
            if p.get("router")!=self.router: raise Fault(409,"Цель RouterOS изменилась","router_target_changed")
            atomic(self.state/"confirmed-plan.json",p)
            atomic(self.state/"active-inventory.json",{"config_sha256":item["config_sha256"],"nodes":item.get("node_inventory",[])})
            (self.state/"router-observed.json").unlink(missing_ok=True)
    def reset_policy(self):
        with self.lock:
            self.no_router_tx()
            if self.job["state"]=="building": raise Fault(409,"Сборка выполняется")
            (self.state/"policy.json").unlink(missing_ok=True)

class Auth:
    def __init__(self,state):
        self.state=state;self.sessions={};self.attempts={};self.lock=threading.Lock()
    def record(self): return read(self.state/"auth.json")
    def login(self,ip,password):
        with self.lock:
            now=time.monotonic()
            self.attempts={k:[t for t in v if now-t<60] for k,v in self.attempts.items() if any(now-t<60 for t in v)}
            if len(self.attempts.get(ip,[]))>=5 or sum(map(len,self.attempts.values()))>=30: raise Fault(429,"Повторите вход через минуту")
            record=self.record()
            if not record: raise Fault(503,"Задайте пароль в локальном shell: xgw-web password")
            self.attempts.setdefault(ip,[]).append(now)
            if not password_ok(record,password): raise Fault(401,"Неверный пароль")
            self.attempts.pop(ip,None)
            (self.state/"install-password.txt").unlink(missing_ok=True)
            self.sessions={k:v for k,v in self.sessions.items() if v["expires"]>now}
            if len(self.sessions)>=16: self.sessions.pop(next(iter(self.sessions)))
            sid=secrets.token_urlsafe(32)
            item={"csrf":secrets.token_urlsafe(32),"expires":now+8*3600,"revision":record["revision"]}
            self.sessions[sid]=item
            return sid,item
    def session(self,sid):
        with self.lock:
            item=self.sessions.get(sid); record=self.record()
            if not item or not record or item["expires"]<=time.monotonic() or item["revision"]!=record["revision"]:
                raise Fault(401,"Войдите в панель")
            return item
    def change_password(self,sid,ip,current,new):
        if not isinstance(new,str) or not 8<=len(new)<=256:
            raise Fault(400,"Пароль должен содержать от 8 до 256 символов")
        with self.lock:
            now=time.monotonic()
            item=self.sessions.get(sid);record=self.record()
            if not item or not record or item["expires"]<=now or item["revision"]!=record["revision"]:
                raise Fault(401,"Войдите в панель")
            self.attempts={k:[t for t in v if now-t<60] for k,v in self.attempts.items() if any(now-t<60 for t in v)}
            if len(self.attempts.get(ip,[]))>=5 or sum(map(len,self.attempts.values()))>=30:
                raise Fault(429,"Повторите через минуту")
            self.attempts.setdefault(ip,[]).append(now)
            if not password_ok(record,current): raise Fault(400,"Неверный текущий пароль")
            new_record=password_record(new)
            atomic(self.state/"auth.json",new_record)
            (self.state/"install-password.txt").unlink(missing_ok=True)
            self.attempts.pop(ip,None)
            new_sid=secrets.token_urlsafe(32)
            item={"csrf":secrets.token_urlsafe(32),"expires":now+8*3600,"revision":new_record["revision"]}
            self.sessions={new_sid:item}
            return new_sid,item
    def logout(self,sid):
        with self.lock: self.sessions.pop(sid,None)

class Handler(BaseHTTPRequestHandler):
    server_version="XGW"
    sys_version=""
    def log_message(self,*args): pass
    def setup(self):
        self.request.settimeout(8)
        super().setup()
    def send(self,status,data,mime="application/json; charset=utf-8",extra=None):
        self.send_response(status)
        self.send_header("Content-Type",mime);self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; connect-src 'self'")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers();self.wfile.write(data)
    def js(self,status,obj,extra=None):
        self.send(status,json.dumps(obj,ensure_ascii=False).encode(),extra=extra)
    def body(self):
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type()!="application/json":
            raise Fault(415,"Требуется JSON")
        try: n=int(self.headers.get("Content-Length","-1"))
        except ValueError: raise Fault(400,"Неверный размер")
        if n<0 or n>MAX_BODY: raise Fault(413,"Запрос слишком большой")
        try:
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict): raise ValueError()
            return data
        except (ValueError,UnicodeError): raise Fault(400,"Неверный JSON")
    def sid(self):
        # The cookie is opaque, and never written in logs or JSON responses.
        for item in self.headers.get("Cookie","").split(";"):
            k,sep,v=item.strip().partition("=")
            if sep and k=="xgw_session": return v
        return ""
    def origin(self):
        # POST requires same origin and a custom header, including login;
        # cross-origin forms and browser preflight requests are not accepted.
        if self.headers.get("X-XGW-Request")!="1": raise Fault(403,"Неверный источник запроса")
        host=self.headers.get("Host","")
        origin=self.headers.get("Origin","")
        if not host or origin!="https://"+host: raise Fault(403,"Неверный источник запроса")
    def dispatch(self,method):
        try:
            if not any(ipaddress.ip_address(self.client_address[0]) in n for n in self.server.allowed): raise Fault(403,"Доступ запрещён")
            route=urlsplit(self.path).path
            if method=="GET" and route in ("/","/app.js","/style.css","/logo.svg","/logo-dark.svg","/favicon.svg"):
                f={"/":"index.html","/app.js":"app.js","/style.css":"style.css","/logo.svg":"logo.svg","/logo-dark.svg":"logo-dark.svg","/favicon.svg":"favicon.svg"}[route]
                mime={"/":"text/html; charset=utf-8","/app.js":"text/javascript; charset=utf-8","/style.css":"text/css; charset=utf-8","/logo.svg":"image/svg+xml","/logo-dark.svg":"image/svg+xml","/favicon.svg":"image/svg+xml"}[route]
                return self.send(200,(self.server.store.base/"web"/f).read_bytes(),mime)
            if method=="POST": self.origin()
            if method=="POST" and route=="/api/login":
                data=self.body()
                sid,item=self.server.auth.login(self.client_address[0],data.get("password"))
                return self.js(200,{"csrf":item["csrf"]},{"Set-Cookie":"xgw_session="+sid+"; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})
            sid=self.sid();session=self.server.auth.session(sid)
            st=self.server.store
            if method=="GET":
                if route=="/api/session": return self.js(200,{"csrf":session["csrf"]})
                if route=="/api/access":
                    return self.js(200,{"networks":[str(n) for n in self.server.allowed],"client":self.client_address[0]})
                if route=="/api/state": return self.js(200,st.current())
                if route=="/api/traffic":
                    period=parse_qs(urlsplit(self.path).query).get("period",["hour"])[0]
                    if period not in PERIODS: raise Fault(400,"Неизвестный период")
                    collector=getattr(self.server,"traffic",None)
                    if collector is None: raise Fault(503,"Статистика недоступна")
                    return self.js(200,collector.report(period))
                if route=="/api/updates":
                    checker=getattr(self.server,"release_check",None)
                    if checker is None: raise Fault(503,"Проверка обновлений недоступна")
                    return self.js(200,checker.check())
                if route=="/api/outbounds": return self.js(200,st.active_nodes())
                if route.startswith("/api/download/"):
                    parts=route.split("/")
                    if len(parts)!=5: raise Fault(404,"Файл не найден")
                    data=st.download(parts[3],parts[4])
                    return self.send(200,data,"application/octet-stream",{"Content-Disposition":'attachment; filename="'+parts[4]+'"'})
                raise Fault(404,"Не найдено")
            if not hmac.compare_digest(session["csrf"],self.headers.get("X-CSRF-Token","")):
                raise Fault(403,"Неверный CSRF-токен")
            data=self.body()
            if route=="/api/password":
                new_sid,item=self.server.auth.change_password(sid,self.client_address[0],data.get("current"),data.get("new"))
                return self.js(200,{"csrf":item["csrf"]},{"Set-Cookie":"xgw_session="+new_sid+"; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})
            if route=="/api/access/plan":
                networks=management_plan_networks(data.get("networks"),self.client_address[0])
                return self.js(200,{"command":management_access_rsc(networks)})
            if route=="/api/logout":
                self.server.auth.logout(sid)
                return self.js(200,{"ok":True},{"Set-Cookie":"xgw_session=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            if route=="/api/policy":
                with st.lock:
                    st.save_policy(data.get("policy"))
                    if st.managed and data.get("apply") is True:
                        operation_id=st.request_build(data.get("scope","full"))
                        return self.js(200,{"ok":True,"operation_id":operation_id})
            elif route=="/api/policy/reset": st.reset_policy()
            elif route=="/api/sources":
                with st.lock:
                    st.save_sources(data.get("sources",""),data.get("mode","replace"),data.get("index"),data.get("name"),data.get("id"))
            elif route=="/api/sources/selection":
                with st.lock:
                    st.save_source_selection(data.get("index"),data.get("id"),data.get("content_sha256"),data.get("exclude_names"),data.get("manual_disabled"))
            elif route=="/api/sources/reveal": return self.js(200,st.reveal_source(data.get("index"),data.get("id")))
            elif route=="/api/sources/refresh": st.request_source_refresh(data.get("index"),data.get("id"))
            elif route=="/api/sources/settings": st.save_source_settings(data.get("settings"))
            elif route=="/api/geo/browse": return self.js(200,st.browse_geo(data))
            elif route=="/api/geo/settings": st.save_settings(data.get("settings"))
            elif route=="/api/geo/refresh": st.refresh()
            elif route=="/api/router/status": st.record_router_status(data.get("report"))
            elif route=="/api/router/devices": return self.js(200,st.record_devices(data.get("report")))
            elif route=="/api/build":
                operation_id=st.request_build(data.get("scope","full"))
                return self.js(200,{"ok":True,"operation_id":operation_id})
            elif route=="/api/router/plan": return self.js(200,st.stage_router())
            elif route=="/api/router/begin": st.begin_router(data.get("release"))
            elif route=="/api/router/prepared": st.router_prepared(data.get("release"),data.get("report"))
            elif route=="/api/router/confirm": st.confirm_router(data.get("release"),data.get("ack"),data.get("report"))
            elif route=="/api/router/abort": st.abort_router(data.get("release"),data.get("ack"),data.get("report"))
            elif route=="/api/apply": st.request_apply(data.get("release"),data.get("router_ack") is True)
            elif route=="/api/confirm": st.confirm(data.get("release"),data.get("ack"))
            else: raise Fault(404,"Не найдено")
            return self.js(200,{"ok":True})
        except Fault as e: self.js(e.status,{"error":e.msg,"error_code":e.code})
        except (OSError,ValueError,TypeError,KeyError,G["UpdateError"],PolicyError):
            try: self.js(500,{"error":"Операция недоступна; проверьте локальное состояние","error_code":"operation_failed"})
            except OSError: pass
    def do_GET(self): self.dispatch("GET")
    def do_POST(self): self.dispatch("POST")

class Server(ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=8
    # Limit simultaneous handlers; TLS negotiation is also time-bounded.
    def __init__(self,address,store,allowed):
        self.store,self.allowed=store,allowed
        self.auth=Auth(store.state);self.slots=threading.BoundedSemaphore(8)
        super().__init__(address,Handler)
    def get_request(self):
        s,addr=super().get_request();s.settimeout(8);return s,addr
    def handle_error(self,request,address): pass
    def process_request(self,request,address):
        if not self.slots.acquire(False):
            self.shutdown_request(request);return
        try: super().process_request(request,address)
        except BaseException: self.slots.release();raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

def management_plan_networks(raw,client):
    if not isinstance(raw,list) or not 1<=len(raw)<=64 or any(not isinstance(x,str) or len(x)>32 for x in raw):
        raise Fault(400,"Укажите от 1 до 64 приватных IPv4 CIDR")
    private=[ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
    networks=[]
    try:
        for value in raw:
            if "/" not in value: raise ValueError()
            n=ipaddress.IPv4Network(value,strict=True)
            if not any(n.subnet_of(p) for p in private): raise ValueError()
            if str(n) not in networks: networks.append(str(n))
        ip=ipaddress.IPv4Address(client)
    except ValueError:
        raise Fault(400,"Допустимы только канонические приватные IPv4 CIDR")
    if not any(ip in ipaddress.IPv4Network(n) for n in networks):
        raise Fault(400,"Список должен сохранять доступ с текущего IP")
    return networks

def management_access_rsc(networks):
    # All interpolated values are canonical CIDRs validated above.
    return r"""{
  :local wanted [:toarray "__NETWORKS__"]
  :onerror accessError in={
    :local ct [/container find where name="xgw"]
    :local env [/container envs find where list="XGW" and key="XGW_WEB_ALLOW"]
    :if (([:len $ct] != 1) || ([:len $env] != 1)) do={ :error "Expected standard XGW container and env" }
    :if ([/container get $ct stopped] != true) do={ :error "Stop the XGW container first" }
    :if ([:len [/ip firewall mangle find where comment="XGW-LAN gate" and disabled=no]] > 0) do={ :error "Disable XGW gate first" }
    :local wanAllow [/ip firewall filter find where comment="XGW WAN allow" and chain=forward and action=accept and disabled=no]
    :local inbound [/ip firewall filter find where comment="XGW-PANEL management inbound" and chain=forward and action=accept]
    :local outbound [/ip firewall filter find where comment="XGW-PANEL management return" and chain=forward and action=accept]
    :local nat [/ip firewall nat find where comment="XGW-PANEL LAN HTTPS" and chain=dstnat and action=dst-nat]
    :local pbr [/ip firewall mangle find where comment="XGW-PANEL management PBR bypass" and chain=prerouting and action=accept]
    :if (([:len $wanAllow] != 1) || ([:len $inbound] != 1) || ([:len $outbound] != 1) || ([:len $nat] != 1) || ([:len $pbr] != 1)) do={ :error "Expected XGW management firewall rules" }
    :local wan [:tostr [/ip firewall filter get $wanAllow out-interface-list]]
    :local wl [/interface list find where name=$wan]
    :if ([:len $wl] != 1) do={ :error "WAN list not found" }
    :if (([:len [:tostr [/interface list get $wl include]]] > 0) || ([:len [:tostr [/interface list get $wl exclude]]] > 0) || ([:len [/interface list member find where list=$wan]] = 0)) do={ :error "Expected nonempty flat WAN list" }
    :local notWan ("!" . $wan)
    :local drop [/ip firewall filter find where comment="XGW-PANEL WAN drop" and chain=forward and action=drop and disabled=no and in-interface-list=$wan and out-interface=bridge-xgw and dst-address=172.31.255.2 and protocol=tcp and dst-port=8443]
    :if ([:len $drop] != 1) do={ :error "Expected active XGW WAN deny" }
    :if (([:tostr [/ip firewall filter get $inbound in-interface-list]] != $notWan) || ([:tostr [/ip firewall filter get $outbound out-interface-list]] != $notWan) || ([:tostr [/ip firewall nat get $nat in-interface-list]] != $notWan) || ([:tostr [/ip firewall mangle get $pbr in-interface-list]] != $notWan)) do={ :error "Unexpected management interface restrictions" }
    :if (([:tostr [/ip firewall filter get $inbound src-address-list]] != "XGW-MGMT") || ([:tostr [/ip firewall filter get $outbound dst-address-list]] != "XGW-MGMT") || ([:tostr [/ip firewall nat get $nat src-address-list]] != "XGW-MGMT") || ([:tostr [/ip firewall mangle get $pbr src-address-list]] != "XGW-MGMT")) do={ :error "Unexpected management address restrictions" }
    # Compare canonical /32 entries even if RouterOS displays bare addresses.
    :local old [/ip firewall address-list find where list="XGW-MGMT"]
    :foreach n in=$wanted do={
      :local exists false
      :foreach id in=$old do={
        :local val [:tostr [/ip firewall address-list get $id address]]
        :if ([:typeof [:find $val "/"]] != "num") do={ :set val ($val . "/32") }
        :if ($val = $n) do={ :set exists true }
      }
      :if (!$exists) do={ /ip firewall address-list add list=XGW-MGMT address=$n comment="XGW-PANEL admin" }
    }
    :foreach id in=$old do={
      :local val [:tostr [/ip firewall address-list get $id address]]
      :if ([:typeof [:find $val "/"]] != "num") do={ :set val ($val . "/32") }
      :local keep false
      :foreach n in=$wanted do={ :if ($n = $val) do={ :set keep true } }
      :if (!$keep) do={ /ip firewall address-list remove $id }
    }
    /container envs set $env value="__NETWORKS__"
    :put "XGW-ACCESS-OK; start container, verify access and Xray before enabling gate"
  } do={ :put ("XGW-ACCESS-ERROR|" . $accessError) }
}
""".replace("__NETWORKS__",",".join(networks))

def management_settings(env):
    bind=str(ipaddress.IPv4Address(env.get("XGW_WEB_BIND","")))
    port=int(env.get("XGW_WEB_PORT","8443"))
    if not 1024<=port<=65535 or port in (1080,12345,11111,11112):
        raise ValueError("invalid or reserved web port")
    raw=[x.strip() for x in env.get("XGW_WEB_ALLOW","").split(",") if x.strip()]
    if not 1<=len(raw)<=64: raise ValueError("explicit management allowlist required")
    nets=[ipaddress.IPv4Network(x,strict=True) for x in raw]
    # No universal access; public ranges require explicit acknowledgement.
    # Limit public prefixes to /24 or narrower; allow ordinary private VPN/LAN CIDRs.
    public=env.get("XGW_WEB_ALLOW_PUBLIC","no")=="yes"
    for n in nets:
        if n.prefixlen==0 or n.overlaps(ipaddress.IPv4Network("224.0.0.0/3")) or n.overlaps(ipaddress.IPv4Network("0.0.0.0/8")):
            raise ValueError("invalid management network")
        if not (n.is_private or n.is_loopback) and (not public or n.prefixlen<24):
            raise ValueError("public management address requires explicit opt-in and /24 or narrower")
    return bind,port,nets


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("serve","password","fingerprint"))
    a=parser.parse_args()
    os.umask(0o077)
    try:
        ensure_state()
        if a.command=="password":
            password=getpass.getpass("New XGW password (8-256 characters): ")
            if not 8<=len(password)<=256 or password!=getpass.getpass("Repeat password: "):
                print("Password not changed.");return 1
            atomic(STATE/"auth.json",password_record(password))
            (STATE/"install-password.txt").unlink(missing_ok=True)
            print("Password saved. Previous sessions revoked.");return 0
        cert_ip=os.environ.get("XGW_WEB_CERT_IP","127.0.0.1")
        if a.command=="fingerprint":
            cert,key=prepare_cert(STATE,cert_ip)
            print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest());return 0
        bind,port,allowed=management_settings(os.environ)
        cert,key=prepare_cert(STATE,cert_ip)
        provision_install_password(STATE,os.environ.get("XGW_INSTALL_BOOTSTRAP")=="yes")
        app=Store(managed=True)
        app.startup_version()
        threading.Thread(target=app.source_scheduler,daemon=True).start()
        server=Server((bind,port),app,allowed)
        server.release_check=ReleaseCheck()
        server.traffic=Traffic(STATE/"traffic.sqlite3",app.traffic_source)
        threading.Thread(target=server.traffic.run,daemon=True).start()
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert,key)
        # Handshake in each worker, after accepted socket gets a timeout.
        raw_get=server.get_request
        def get_tls():
            sock,addr=raw_get()
            if not any(ipaddress.ip_address(addr[0]) in n for n in allowed):
                sock.close();raise OSError("address denied")
            return ctx.wrap_socket(sock,server_side=True,do_handshake_on_connect=False),addr
        server.get_request=get_tls
        print("XGW WEB: HTTPS listening on configured management address",flush=True)
        server.serve_forever(poll_interval=.5)
        return 0
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,G["UpdateError"]):
        print("XGW WEB: startup/command failed; check mount, TLS and allowed addresses",file=sys.stderr,flush=True)
        return 1
if __name__=="__main__": sys.exit(main())
