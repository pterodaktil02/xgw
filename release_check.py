"""Read-only, explicit GitHub release check. Never runs a downloaded script."""
import http.client
import json
import re
import threading
import time

VERSION = "0.9.0"
REPO = "pterodaktil02/xgw"
TAG = re.compile(r"v(\d{1,5})\.(\d{1,5})\.(\d{1,5})\Z")
def version(tag):
    m = TAG.fullmatch(tag) if isinstance(tag,str) else None
    return tuple(map(int,m.groups())) if m else None

def fetch_command(tag,filename):
    if not version(tag) or filename not in ("update.rsc","rollback.rsc"): raise ValueError("Invalid asset")
    name=f"xgw-{tag}-{filename}"
    url=f"https://github.com/{REPO}/releases/download/{tag}/{filename}"
    return ('{\n  :onerror fetchError in={\n'
            f'    :local result [/tool fetch url="{url}" check-certificate=yes http-max-redirect-count=5 output=file dst-path="{name}" as-value]\n'
            '    :if (($result->"status") != "finished") do={ :error "Download not finished" }\n'
            f'    /import file-name="{name}"\n'
            '  } do={ :put ("XGW-FETCH-ERROR|" . $fetchError) }\n}')

def select_release(rows):
    if not isinstance(rows,list): raise ValueError("Invalid releases")
    choices=[]
    for row in rows:
        if not isinstance(row,dict) or row.get("draft") is not False: continue
        tag=row.get("tag_name")
        v=version(tag)
        if not v: continue
        assets={a.get("name") for a in row.get("assets",[]) if isinstance(a,dict)}
        if not {"update.rsc",f"xgw-{tag[1:]}-arm64-install.zip"} <= assets: continue
        choices.append((v,tag,bool(row.get("prerelease"))))
    if not choices: return {"current":VERSION,"available":None,"checked":True}
    v,tag,beta=max(choices)
    return {"current":VERSION,"available":tag[1:],"newer":v>version("v"+VERSION),
            "beta":beta,"checked":True,"release_url":f"https://github.com/{REPO}/releases/tag/{tag}",
            "command":fetch_command(tag,"update.rsc") if v>version("v"+VERSION) else None}

class ReleaseCheck:
    def __init__(self):
        self.lock=threading.Lock()
        self.cached=None
        self.at=0
    def check(self):
        with self.lock:
            if self.cached and time.monotonic()-self.at<60: return self.cached
            conn=http.client.HTTPSConnection("api.github.com",timeout=8)
            try:
                conn.request("GET",f"/repos/{REPO}/releases?per_page=30",headers={"User-Agent":"XGW/"+VERSION,"Accept":"application/vnd.github+json","Connection":"close"})
                r=conn.getresponse()
                raw=r.read(2*1024*1024+1)
                if r.status!=200 or len(raw)>2*1024*1024: raise ValueError("GitHub response")
                self.cached=select_release(json.loads(raw))
            except (OSError,ValueError,TypeError,http.client.HTTPException):
                self.cached={"current":VERSION,"checked":False,"error":"GitHub недоступен. Используйте архив релиза с USB."}
            finally: conn.close()
            self.at=time.monotonic()
            return self.cached
