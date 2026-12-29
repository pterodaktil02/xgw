"""Read-only, explicit GitHub release check. Never runs a downloaded script."""
import hashlib
import http.client
import json
import re
import threading
import time
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, Request
from urllib.parse import urlsplit

VERSION = "0.9.4"
REPO = "pterodaktil02/xgw"
TAG = re.compile(r"v(\d{1,5})\.(\d{1,5})\.(\d{1,5})\Z")
def version(tag):
    m = TAG.fullmatch(tag) if isinstance(tag,str) else None
    return tuple(map(int,m.groups())) if m else None

SCRIPT_NAMES = ("install.rsc", "update.rsc", "rollback.rsc", "cleanup.rsc", "retry.rsc")
MAX_SCRIPT = 60 * 1024  # RouterOS file contents is limited; never hash a prefix.
MAX_MANIFEST = 8192
HASH512 = re.compile(r"[0-9a-f]{128}\Z")
IMAGE_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
IMAGE_ID = re.compile(r"[0-9a-f]{64}\Z")


def image_pin(tag, digest, image_id):
    if (not version(tag) or not isinstance(digest,str) or not IMAGE_DIGEST.fullmatch(digest)
        or not isinstance(image_id,str) or not IMAGE_ID.fullmatch(image_id)):
        raise ValueError("Invalid release image identity")
    return f"{tag[1:]}@{digest}@{image_id}"


def fetch_command(tag, filename, sha512, size, *, image_digest=None, image_id=None):
    if (not version(tag) or filename not in SCRIPT_NAMES or
        not isinstance(sha512,str) or not HASH512.fullmatch(sha512) or
        type(size) is not int or not 1 <= size <= MAX_SCRIPT):
        raise ValueError("Invalid asset integrity metadata")
    if filename in ("install.rsc", "update.rsc"):
        pin=image_pin(tag,image_digest,image_id)
        init='  :global xgwReleasePin\n  :set xgwReleasePin ""\n'
        handoff=f'    :set xgwReleasePin "{pin}"\n'
        cleanup='    :set xgwReleasePin ""\n'
        failed_cleanup=':set xgwReleasePin ""; '
    else:
        init=handoff=cleanup=failed_cleanup=""
    name=f"xgw-{tag}-{filename}"
    url=f"https://raw.githubusercontent.com/{REPO}/{tag}/{filename}"
    return ('{\n'+init+'  :onerror fetchError in={\n'
            f'    :local result [/tool fetch url="{url}" check-certificate=yes http-max-redirect-count=5 output=file dst-path="{name}" as-value]\n'
            '    :if (($result->"status") != "finished") do={ :error "Download not finished" }\n'
            f'    :local f [/file find where name="{name}"]\n'
            '    :if ([:len $f] != 1) do={ :error "Downloaded file missing or ambiguous" }\n'
            f'    :if ([/file get $f size] != {size}) do={{ :error "RSC size mismatch" }}\n'
            '    :local payload [/file get $f contents]\n'
            f'    :if ([:len $payload] != {size}) do={{ :error "RSC incomplete read" }}\n'
            f'    :if ([:convert $payload from=raw to=hex transform=sha512] != "{sha512}") do={{ :error "RSC SHA512 mismatch" }}\n'
            '    :put "XGW-RSC-SHA512-OK"\n'
            +handoff+f'    /import file-name="{name}"\n'
            +cleanup+'  } do={ '+failed_cleanup+':put ("XGW-FETCH-ERROR|" . $fetchError) }\n}')


def local_script_command(filename):
    """The expected maintenance script is part of THIS installed image."""
    if filename not in ("rollback.rsc", "cleanup.rsc"): return None
    try:
        data=Path(__file__).with_name(filename).read_bytes()
        return fetch_command("v"+VERSION,filename,hashlib.sha512(data).hexdigest(),len(data))
    except (OSError,ValueError):
        return None


def rollback_command():
    return local_script_command("rollback.rsc")

def cleanup_command():
    return local_script_command("cleanup.rsc")

def parse_manifest(data, tag):
    if not isinstance(data,bytes) or len(data)>MAX_MANIFEST:
        raise ValueError("Invalid checksum manifest")
    manifest=json.loads(data)
    if (not isinstance(manifest,dict) or manifest.get("schema") != 2 or
        manifest.get("tag") != tag or not isinstance(manifest.get("scripts"),dict) or
        not set(SCRIPT_NAMES[:3]) <= manifest["scripts"].keys() <= set(SCRIPT_NAMES)):
        raise ValueError("Invalid checksum manifest")
    image_pin(tag,manifest.get("image_digest"),manifest.get("image_id"))
    for name,meta in manifest["scripts"].items():
        if not isinstance(meta,dict) or set(meta)!={"sha512","size"}:
            raise ValueError("Invalid checksum manifest")
        fetch_command(tag,name,meta["sha512"],meta["size"],image_digest=manifest["image_digest"],image_id=manifest["image_id"])
    return manifest


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u=urlsplit(newurl)
        if (u.scheme != "https" or u.hostname not in ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com") or
            u.username is not None or u.password is not None or u.port not in (None,443)):
            raise ValueError("Unsafe release redirect")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def download_manifest(tag):
    if not version(tag): raise ValueError("Invalid release tag")
    url=f"https://github.com/{REPO}/releases/download/{tag}/release-integrity.json"
    with build_opener(ReleaseRedirect()).open(Request(url,headers={"User-Agent":"XGW/"+VERSION}),timeout=8) as response:
        return response.read(MAX_MANIFEST+1)


def select_release(rows, load_manifest=None):
    if not isinstance(rows,list): raise ValueError("Invalid releases")
    choices=[]
    for row in rows:
        if not isinstance(row,dict) or row.get("draft") is not False: continue
        tag=row.get("tag_name")
        v=version(tag)
        if not v: continue
        assets={a.get("name"):a for a in row.get("assets",[]) if isinstance(a,dict) and isinstance(a.get("name"),str)}
        if not {"update.rsc",f"xgw-{tag[1:]}-arm64-install.zip"} <= assets.keys(): continue
        choices.append((v,tag,bool(row.get("prerelease")),assets,row.get("immutable") is True))
    if not choices: return {"current":VERSION,"available":None,"checked":True}
    v,tag,beta,assets,immutable=max(choices,key=lambda x:x[0])
    result={"current":VERSION,"available":tag[1:],"newer":v>version("v"+VERSION),
            "beta":beta,"checked":True,"release_url":f"https://github.com/{REPO}/releases/tag/{tag}",
            "immutable":immutable,"command":None}
    if not result["newer"]: return result
    try:
        if load_manifest is None or "release-integrity.json" not in assets:
            raise ValueError("Missing manifest")
        data=load_manifest(tag)
        manifest_asset=assets["release-integrity.json"]
        if len(data)!=manifest_asset.get("size"):
            raise ValueError("Manifest size mismatch")
        digest=manifest_asset.get("digest")
        if digest != "sha256:"+hashlib.sha256(data).hexdigest():
            raise ValueError("Manifest digest missing or mismatch")
        manifest=parse_manifest(data,tag)
        meta=manifest["scripts"]["update.rsc"]
        if meta["size"]!=assets["update.rsc"].get("size"):
            raise ValueError("Script size mismatch")
        result["command"]=fetch_command(tag,"update.rsc",meta["sha512"],meta["size"],image_digest=manifest["image_digest"],image_id=manifest["image_id"])
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        result["error"]="Не удалось проверить SHA-512 и digest образа выпуска. Команда обновления не сформирована. Проверьте релиз на GitHub."
    return result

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
                self.cached=select_release(json.loads(raw),download_manifest)
            except (OSError,ValueError,TypeError,http.client.HTTPException):
                self.cached={"current":VERSION,"checked":False,"error":"GitHub недоступен. Используйте архив релиза с USB."}
            finally: conn.close()
            self.at=time.monotonic()
            return self.cached
