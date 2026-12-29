#!/usr/bin/env python3
"""XGW: staged geodata updates; supervises the unmodified Xray binary."""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

# The installed supervisor lives in /usr/local/bin; shared modules are elsewhere.
sys.path.insert(0,str(Path("/usr/local/share/xgw") if Path(__file__).resolve().parent==Path("/usr/local/bin") else Path(__file__).resolve().parent))
from geo_browser import binary as geo_binary, index_path, index_valid

KINDS = ("geoip", "geosite")
LIMITS = {"geoip": 128 * 1024**2, "geosite": 128 * 1024**2}
DEFAULT_FILE = Path("/usr/local/share/xgw/geo-settings.example.json")
STATE = Path(os.environ.get("XGW_GEO_STATE", "/state/geo"))
BUILTIN = Path(os.environ.get("XRAY_LOCATION_ASSET", "/usr/local/share/xray"))
SETTINGS = Path(os.environ.get("XGW_GEO_SETTINGS", "/config/geo-settings.json"))
CONFIG = Path(os.environ.get("XGW_CONFIG", "/config/config.json"))
IMPORT_DIR = Path("/config/geo-import")
METRICS = {"tag":"xgw-metrics","listen":"127.0.0.1:11111"}
RELEASE = re.compile(r"release-[a-f0-9]{32}\Z")
CONFIG_SHA = re.compile(r"[a-f0-9]{64}\Z")
GEN = re.compile(r"gen-[a-f0-9]{32}\Z")
SHA = re.compile(r"[a-fA-F0-9]{64}\Z")
TAG = re.compile(r"[a-zA-Z0-9_-]{1,100}\Z")
class UpdateError(Exception): pass
class CoreExit(Exception): pass
class Stop(BaseException): pass

def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

def announce(msg):
    print("XGW GEO: " + msg, flush=True)

def sync_dir(p):
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def atomic_json(path, data):
    fd, tmp = tempfile.mkstemp(prefix=".json-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n"); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def read_json(path):
    if path.stat().st_size > 1024**2:
        raise UpdateError("JSON too large")
    return json.loads(path.read_text(encoding="utf-8"))

def settings(path=SETTINGS, default=DEFAULT_FILE):
    data = read_json(default)
    if path.exists():
        custom = read_json(path)
        if not isinstance(custom, dict) or set(custom)-set(data):
            raise UpdateError("invalid geo-settings fields")
        for key, value in custom.items():
            if key in KINDS:
                if not isinstance(value, dict) or set(value)-set(data[key]):
                    raise UpdateError("invalid asset settings")
                # Do not silently use the default source's checksum on a custom URL.
                if "url" in value and value["url"] != data[key]["url"] and "checksum_url" not in value:
                    raise UpdateError("custom URL requires checksum_url (or explicit null)")
                data[key].update(value)
            else: data[key] = value
    if type(data["auto_update"]) is not bool or type(data["interval_seconds"]) is not int or not 60 <= data["interval_seconds"] <= 604800:
        raise UpdateError("invalid schedule (interval: 60..604800 seconds)")
    for kind in KINDS:
        a = data[kind]
        if not isinstance(a["test_tag"], str) or not TAG.fullmatch(a["test_tag"]):
            raise UpdateError("invalid test_tag")
        for field in ("url", "checksum_url"):
            val = a[field]
            if field == "checksum_url" and val is None: continue
            if not isinstance(val, str) or len(val)>4096 or any(ord(c)<33 for c in val):
                raise UpdateError("invalid asset URL")
            u = urlsplit(val)
            if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment:
                raise UpdateError("asset URLs must be HTTPS without credentials or fragments")
    return data

def fingerprint(path, limit):
    if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= limit:
        raise UpdateError("missing, empty or oversized asset")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024**2), b""):
            size += len(chunk)
            if size > limit: raise UpdateError("oversized asset")
            digest.update(chunk)
    return {"size": size, "sha256": digest.hexdigest()}

def checksum(path):
    try:
        if path.stat().st_size > 16384: raise UpdateError("checksum too large")
        lines = path.read_text(encoding="ascii").strip().splitlines()
        # One standard sha256sum record or a bare hash (not a multi-file manifest).
        if len(lines) != 1: raise UpdateError("ambiguous checksum")
        parts = lines[0].split(maxsplit=1)
        if not parts or not SHA.fullmatch(parts[0]): raise UpdateError("invalid SHA256")
        return parts[0].lower()
    except (OSError, UnicodeError) as e:
        raise UpdateError("cannot read checksum") from e

def durable_copy(source, dest, limit):
    if not source.is_file() or source.is_symlink(): raise UpdateError("missing regular asset")
    with source.open("rb") as fi, dest.open("xb") as fo:
        written = 0
        while chunk := fi.read(1024**2):
            written += len(chunk)
            if written > limit: raise UpdateError("oversized asset")
            fo.write(chunk)
        fo.flush(); os.fsync(fo.fileno())

def state_ptr(state):
    try:
        obj = read_json(state/"active.json")
        if not isinstance(obj, dict): return {}
        for k in ("active", "previous"):
            val = obj.get(k)
            if val != "builtin" and (not isinstance(val, str) or not GEN.fullmatch(val)):
                return {}
        return obj
    except (OSError, ValueError, UpdateError): return {}

def asset_dir(state, name, builtin):
    if name == "builtin": return builtin
    if not isinstance(name, str) or not GEN.fullmatch(name): raise UpdateError("invalid generation")
    path = state/name
    if path.is_symlink() or not path.is_dir(): raise UpdateError("generation missing")
    return path

def facts(directory):
    return {k: fingerprint(directory/(k+".dat"), LIMITS[k]) for k in KINDS}

def config_pointer(state):
    try:
        p=read_json(state/"config-active.json")
        if not isinstance(p,dict): return {}
        for ref in (p.get("active"),p.get("previous")):
            if ref is not None and (not isinstance(ref,dict) or not CONFIG_SHA.fullmatch(str(ref.get("sha256","")))):
                return {}
        return p
    except (OSError,ValueError,TypeError,UpdateError): return {}

def managed_path(state, ref):
    if not isinstance(ref,dict) or not CONFIG_SHA.fullmatch(str(ref.get("sha256",""))):
        raise UpdateError("invalid managed config reference")
    path=state/"configs"/(ref["sha256"]+".json")
    if fingerprint(path,1024**2)["sha256"]!=ref["sha256"]:
        raise UpdateError("managed config hash mismatch")
    return path

def config_mode(parsed,mode):
    if not isinstance(parsed,dict) or "geodata" in parsed or parsed.get("metrics")!=METRICS:
        raise UpdateError("invalid managed configuration")
    if "api" in parsed and parsed["api"]!={"tag":"xgw-api","listen":"127.0.0.1:11112","services":["RoutingService"]}:
        raise UpdateError("invalid managed API configuration")
    ins=parsed.get("inbounds",[])
    required=[("probe-socks","127.0.0.1",1080,"socks")]
    if mode=="tproxy": required.append(("lan-tproxy","0.0.0.0",12345,"tunnel"))
    if mode not in ("socks","tproxy") or not isinstance(ins,list) or len(ins)!=len(required):
        raise UpdateError("config mode mismatch")
    actual=[tuple(n.get(k) for k in ("tag","listen","port","protocol")) for n in ins]
    if set(actual)!=set(required): raise UpdateError("config mode mismatch")


def stop_process(p, timeout=5):
    if p is None: return
    if p.poll() is None:
        p.terminate()
        try: p.wait(timeout=timeout)
        except subprocess.TimeoutExpired: p.kill(); p.wait()

class Manager:
    def __init__(self, state=STATE, builtin=BUILTIN, config=CONFIG,
                 settings_file=SETTINGS, default=DEFAULT_FILE, import_dir=IMPORT_DIR):
        self.state, self.builtin, self.config = state, builtin, config
        self.settings_file, self.default, self.import_dir = settings_file, default, import_dir
        self.core = None
        self.active = None
        self.previous = "builtin"
        self.info = {}
        self.status = {}
        self.seed_config=config
        self.mode=os.environ.get("XGW_MODE","socks")
        self.web_enabled=bool(os.environ.get("XGW_WEB_BIND"))
        self.config_ref=None
        self.set_config(config)
        try:
            old = read_json(state/"status.json")
            if isinstance(old, dict): self.status = old
        except (OSError, ValueError, UpdateError): pass

    def set_config(self, path, ref=None):
        parsed=read_json(path)
        if "geodata" in parsed:
            raise UpdateError("remove native geodata scheduler; XGW owns updates")
        if ref is not None: config_mode(parsed,self.mode)
        self.config=path
        self.config_ref=ref
        self.cfg_sha=hashlib.sha256(path.read_bytes()).hexdigest()
        self.metrics_overlay=None
        self.metrics_enabled=parsed.get("metrics")==METRICS
        if self.web_enabled and "metrics" not in parsed and not any(
                n.get("tag")==METRICS["tag"] for n in parsed.get("outbounds",[])):
            self.metrics_overlay=self.state/"metrics-overlay.json"
            atomic_json(self.metrics_overlay,{"metrics":METRICS})
            self.metrics_enabled=True

    def write_status(self, **kw):
        self.status.update(kw)
        self.status.update(active=self.active, previous=self.previous, files=self.info, config_sha256=self.cfg_sha,
            metrics_enabled=self.metrics_enabled,managed_config=self.config_ref,
            asset_directory=str(self.builtin if self.active == "builtin" else self.state/self.active) if self.active else None)
        atomic_json(self.state/"status.json", self.status)

    def alive(self):
        if self.core is not None and self.core.poll() is not None:
            raise CoreExit()

    def run_checked(self, args, timeout, env=None, keep_core=True):
        # Poll instead of blocking for a whole download: if Xray dies, PID 1
        # must also exit promptly. Do not print URLs/config contents on errors.
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            end = time.monotonic()+timeout
            while p.poll() is None:
                if keep_core: self.alive()
                if time.monotonic() >= end: raise UpdateError("operation timed out")
                time.sleep(.15)
            if p.returncode != 0: raise UpdateError("command failed")
        finally: stop_process(p)

    def env(self, directory):
        return {**os.environ, "XRAY_LOCATION_ASSET": str(directory)}

    def download(self, url, dest, limit):
        self.run_checked(["curl","-q","--fail","--silent","--show-error",
            "--noproxy","*","--proto","=https","--proto-redir","=https",
            "--location","--max-redirs","5","--connect-timeout","10",
            "--max-time","120","--max-filesize",str(limit),
            "--output",str(dest),"--",url], 125)
        if not dest.is_file() or not 0 < dest.stat().st_size <= limit:
            raise UpdateError("empty or oversized download")

    def core_args(self):
        return ["-config",str(self.config)]+(["-config",str(self.metrics_overlay)] if self.metrics_overlay else [])

    def validate(self, directory, tags=None):
        # Never pass live credentials to a test log. Actual configured categories
        # must all resolve with the staged files, even if they are not in smoke.
        try:
            self.run_checked(["xray","run","-test",*self.core_args()],
                             60,self.env(directory))
        except UpdateError as e:
            raise UpdateError("Xray rejected the active configuration or its categories") from e
        if tags:
            smoke = {"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1",
                "port":1080,"protocol":"socks","tag":"test"}],
                "outbounds":[{"protocol":"freedom","tag":"direct"}],
                "routing":{"domainStrategy":"AsIs","rules":[
                    {"type":"field","ip":["geoip:"+tags["geoip"]],"outboundTag":"direct"},
                    {"type":"field","domain":["geosite:"+tags["geosite"]],"outboundTag":"direct"}]}}
            with tempfile.TemporaryDirectory(prefix="xgw-smoke-") as tmp:
                path = Path(tmp)/"test.json"
                path.write_text(json.dumps(smoke))
                try:
                    self.run_checked(["xray","run","-test","-config",str(path)],
                                     60,self.env(directory))
                except UpdateError as e:
                    raise UpdateError("Xray rejected a GeoIP/GeoSite test category") from e

    def start_core(self, directory):
        self.core = subprocess.Popen(["xray","run",*self.core_args()],env=self.env(directory))
        self.status["core_instance"]=uuid.uuid4().hex
        try:
            end = time.monotonic()+15
            good = 0
            while time.monotonic() < end:
                self.alive()
                try:
                    with socket.create_connection(("127.0.0.1",1080),timeout=.5) as conn:
                        conn.settimeout(.5)
                        conn.sendall(b"\x05\x01\x00")
                        reply = b""
                        while len(reply)<2:
                            b = conn.recv(2-len(reply))
                            if not b: break
                            reply += b
                        good = good+1 if reply == b"\x05\x00" else 0
                except OSError: good = 0
                if good >= 3: return
                time.sleep(.4)
            raise UpdateError("SOCKS readiness timeout")
        except (UpdateError, CoreExit):
            stop_process(self.core); self.core = None
            raise UpdateError("Xray failed startup/readiness")

    def stop_core(self):
        stop_process(self.core)
        self.core = None

    def startup(self):
        pointer=config_pointer(self.state)
        self.write_status(state="starting",core_ready=False)
        for ref in (pointer.get("active"),pointer.get("previous"),None):
            try:
                self.set_config(managed_path(self.state,ref) if ref else self.seed_config,ref)
                self._startup_geo()
                if pointer and ref!=pointer.get("active"):
                    atomic_json(self.state/"config-active.json",{"active":ref,"previous":None})
                    self.write_status(config_boot_fallback=True)
                    announce("managed config fallback completed")
                return
            except (UpdateError,OSError,ValueError,TypeError,KeyError):
                self.stop_core()
                announce("configuration generation rejected")
        raise UpdateError("no working configuration")

    def _startup_geo(self):
        pointer = state_ptr(self.state)
        for name in dict.fromkeys([pointer.get("active"),pointer.get("previous"),"builtin"]):
            if not name: continue
            try:
                directory = asset_dir(self.state,name,self.builtin)
                info = facts(directory)
                if name != "builtin":
                    meta = read_json(directory/"meta.json")
                    for kind in KINDS:
                        if meta["files"][kind]["sha256"] != info[kind]["sha256"]:
                            raise UpdateError("stored checksum mismatch")
                    info = meta["files"]
                else:
                    for kind in KINDS:
                        info[kind].update(checksum="bundled",validation="image; active config checked")
                try:
                    self.validate(directory)
                    self.start_core(directory)
                except (UpdateError,OSError):
                    if not self.metrics_overlay: raise
                    # Diagnostics must not prevent startup of a legacy config.
                    self.stop_core()
                    self.metrics_overlay=None
                    self.metrics_enabled=False
                    announce("optional metrics overlay unavailable; starting original configuration")
                    self.validate(directory)
                    self.start_core(directory)
                self.active, self.info = name, info
                # Do not keep a knowingly broken active generation as fallback.
                self.previous = pointer.get("previous","builtin") if name == pointer.get("active") else "builtin"
                if self.previous == name: self.previous = "builtin"
                atomic_json(self.state/"active.json",{"active":name,"previous":self.previous})
                self.write_status(state="running",core_ready=True,
                    startup_at=stamp(),startup_fallback=bool(pointer and pointer.get("active")!=name))
                announce("running from "+name)
                self.prune()
                return
            except (UpdateError,OSError,ValueError,KeyError,TypeError) as e:
                self.stop_core()
                reason = str(e) if isinstance(e,UpdateError) else type(e).__name__
                announce("stored generation rejected: "+name+"; "+reason)
        raise UpdateError("no working geodata/config")

    def prune(self):
        # Keep active + last known good + immutable image assets. Only delete
        # directories owned by this manager and never follow a symlink.
        for p in self.state.iterdir():
            if p.is_dir() and not p.is_symlink() and (GEN.fullmatch(p.name) or re.fullmatch(r"stage-[a-zA-Z0-9_-]+",p.name)):
                if p.name not in (self.active,self.previous):
                    shutil.rmtree(p)

    def prepare_indexes(self, directory, info, reuse=None, reuse_info=None):
        """Generate/reuse the matching sidecars before publishing a generation.
        The current Xray stays alive; the existing manager owns this transaction.
        """
        for kind in KINDS:
            dat=directory/(kind+".dat"); idx=index_path(dat)
            sha,size=info[kind]["sha256"],info[kind]["size"]
            if index_valid(idx,kind,sha,size):continue
            if reuse is not None and reuse_info and reuse_info[kind]["sha256"]==sha:
                source=index_path(reuse/(kind+".dat"))
                if index_valid(source,kind,sha,size):
                    try:os.link(source,idx)
                    except OSError:durable_copy(source,idx,8*1024**2)
                    continue
            self.write_status(state="indexing",core_ready=True,indexing={"kind":kind,"started_at":stamp()})
            # Nice + one Go scheduler thread limits contention with live Xray.
            env={**os.environ,"GOMAXPROCS":"1","GOMEMLIMIT":"64MiB"}
            process=subprocess.Popen(["nice","-n","10",geo_binary(),"index",kind,str(dat),str(idx)],env=env,stdin=subprocess.DEVNULL)
            try:
                end=time.monotonic()+7200
                while process.poll() is None:
                    self.alive()
                    if time.monotonic()>end:raise UpdateError("Geo index timed out")
                    time.sleep(.15)
                if process.returncode or not index_valid(idx,kind,sha,size):
                    raise UpdateError("Geo index failed")
            finally:stop_process(process)

    def prepare_active_indexes(self):
        # Migration from old XGW: the core is started first, then indexes are
        # prepared. Failure disables only the viewer, not routing.
        directory=asset_dir(self.state,self.active,self.builtin)
        try:
            self.prepare_indexes(directory,self.info)
            self.write_status(state="running",core_ready=True,indexing=None,index_error=None)
        except (OSError,ValueError,UpdateError):
            self.write_status(state="running",core_ready=True,indexing=None,index_error="Geo index unavailable")
            announce("Geo index unavailable; Xray continues")

    def update(self, mode, cfg):
        current = asset_dir(self.state,self.active,self.builtin)
        stage = Path(tempfile.mkdtemp(prefix="stage-",dir=self.state))
        results = {}
        phase = "prepare"
        try:
            old = facts(current)
            for kind in KINDS:
                phase = kind
                self.alive()
                a, limit = cfg[kind], LIMITS[kind]
                path, check = stage/(kind+".dat"), stage/(kind+".sha256sum")
                expected = None
                if mode == "local":
                    sidecar = self.import_dir/(kind+".dat.sha256sum")
                    if sidecar.exists(): expected = checksum(sidecar)
                    durable_copy(self.import_dir/(kind+".dat"),path,limit)
                else:
                    if a["checksum_url"] is not None:
                        self.download(a["checksum_url"],check,16384)
                        expected = checksum(check)
                    if expected is not None and expected == old[kind]["sha256"]:
                        # Reuse immutable identical content: no second network download.
                        try: os.link(current/(kind+".dat"),path)
                        except OSError: durable_copy(current/(kind+".dat"),path,limit)
                    else:
                        self.download(a["url"],path,limit)
                actual = fingerprint(path,limit)
                if expected is not None and expected != actual["sha256"]:
                    raise UpdateError("checksum mismatch")
                results[kind] = {**actual,"checksum":"verified" if expected else "not provided",
                    "source":mode,"checked_at":stamp(),"validation":"pending"}
                with path.open("rb") as f: os.fsync(f.fileno())
                if check.exists(): check.unlink()
            phase = "validation"
            if hashlib.sha256(self.config.read_bytes()).hexdigest()!=self.cfg_sha:
                raise UpdateError("config changed; restart container explicitly")
            self.validate(stage,{k:cfg[k]["test_tag"] for k in KINDS})
            for k in KINDS:
                results[k].update(validation="Xray active config and category test passed",
                    test_tag=cfg[k]["test_tag"])
            phase = "indexing"
            if all(results[k]["sha256"] == old[k]["sha256"] for k in KINDS):
                self.prepare_indexes(current,old)
                self.info = results
                self.write_status(state="running",core_ready=True,last_success=stamp(),
                                  last_result="unchanged",last_error=None,candidate_files={},failed_asset=None,indexing=None,index_error=None)
                announce("verified; unchanged, no restart")
                return
            self.prepare_indexes(stage,results,current,old)
            phase = "activation"
            if hashlib.sha256(self.config.read_bytes()).hexdigest()!=self.cfg_sha:
                raise UpdateError("config changed; restart container explicitly")
            name = "gen-"+uuid.uuid4().hex
            atomic_json(stage/"meta.json",{"created_at":stamp(),"files":results})
            candidate = self.state/name
            os.rename(stage,candidate); stage = None
            sync_dir(self.state)
            old_name = self.active
            self.write_status(state="activating",core_ready=False,candidate_files=results,indexing=None)
            self.stop_core()
            try:
                self.start_core(candidate)
                # Publish only after Xray accepted the files and SOCKS is ready.
                atomic_json(self.state/"active.json",{"active":name,"previous":old_name})
            except (UpdateError,OSError):
                self.stop_core()
                self.start_core(current)
                # If publishing failed after rename, explicitly restore old pointer
                # before removing the unused candidate.
                atomic_json(self.state/"active.json",{"active":old_name,"previous":self.previous})
                shutil.rmtree(candidate,ignore_errors=True)
                announce("candidate rejected; previous core restored")
                raise UpdateError("candidate failed; previous generation restored")
            self.active, self.previous, self.info = name, old_name, results
            self.write_status(state="running",core_ready=True,last_success=stamp(),
                              last_result="updated",last_error=None,candidate_files={},failed_asset=None,indexing=None,index_error=None)
            announce("updated and activated "+name)
            self.prune()
        except (UpdateError,OSError,ValueError) as e:
            # Only controlled error strings are printed (no source URL or credentials).
            msg = str(e) if isinstance(e,UpdateError) else "I/O or configuration error"
            self.write_status(state="running" if self.core and self.core.poll() is None else "error",
                core_ready=bool(self.core and self.core.poll() is None),
                last_result="failed",last_error=phase+": "+msg,failed_asset=phase,
                candidate_files=results,indexing=None)
            announce("update failed; "+phase+": "+msg)
            if self.core is None or self.core.poll() is not None: raise CoreExit()
        finally:
            if stage is not None: shutil.rmtree(stage,ignore_errors=True)

    def probe_config(self, parsed):
        # A SOCKS handshake alone proves only that the local socket is alive.
        # Probe through the generated probe-pool (its fallback is always block).
        url=(parsed.get("burstObservatory",{}).get("pingConfig",{}).get("destination")
             or parsed.get("observatory",{}).get("probeUrl"))
        if not isinstance(url,str) or urlsplit(url).scheme!="https":
            raise UpdateError("missing HTTPS probe")
        deadline=time.monotonic()+70
        while time.monotonic()<deadline:
            try:
                self.run_checked(["curl","-q","--fail","--silent","--head",
                    "--noproxy","","--proto","=https","--socks5-hostname","127.0.0.1:1080",
                    "--max-time","8","--output","/dev/null","--",url],10)
                return
            except UpdateError: time.sleep(2)
        raise UpdateError("no working proxy after config switch")

    def prune_configs(self, ptr):
        keep={r["sha256"]+".json" for r in (ptr.get("active"),ptr.get("previous")) if r}
        directory=self.state/"configs"
        if directory.is_dir() and not directory.is_symlink():
            for path in directory.iterdir():
                if path.name not in keep and (CONFIG_SHA.fullmatch(path.stem) or path.name.startswith(".stage-")) and path.is_file() and not path.is_symlink():
                    path.unlink()

    def apply_config(self, request):
        # Only the supervisor can stop/start Xray. Config and inventory commit
        # together AFTER the new core has passed syntax and real proxy checks.
        identifier=request.get("id") if isinstance(request,dict) else None
        before=(self.config,self.config_ref,self.cfg_sha,self.metrics_overlay,self.metrics_enabled)
        old_ptr=config_pointer(self.state)
        stopped=False
        stage=None
        try:
            if not isinstance(identifier,str) or not re.fullmatch(r"[a-f0-9]{32}",identifier):
                raise UpdateError("invalid apply request")
            if request.get("mode")!=self.mode or request.get("expected_sha256")!=self.cfg_sha:
                raise UpdateError("active configuration changed")
            if not isinstance(request.get("created"),(int,float)) or not 0<=time.time()-request["created"]<=900:
                raise UpdateError("expired apply request")
            web=self.state.parent/"web"
            latest=read_json(web/"latest.json")
            name=request.get("release")
            if not isinstance(name,str) or not RELEASE.fullmatch(name) or name!=latest.get("release"):
                raise UpdateError("candidate no longer current")
            target_path=self.seed_config.parent/"router-settings.json"
            target=read_json(target_path) if target_path.exists() else None
            if latest.get("router")!=target:
                raise UpdateError("router target changed")
            if self.mode=="tproxy" and request.get("router_ack") is not True:
                confirmed=read_json(web/"confirmed-plan.json")
                if latest.get("router_generation")!=confirmed.get("generation") or confirmed.get("schema") not in (4,5) or confirmed.get("router")!=target:
                    raise UpdateError("RouterOS plan not confirmed")
            if latest.get("scope")=="router":
                tx=read_json(web/"router-transaction.json")
                router_release=latest.get("router_release")
                plan=read_json(web/"router-latest.json")
                if (request.get("router_ack") is not True or tx.get("phase")!="prepared" or
                    tx.get("release")!=router_release or plan.get("release")!=router_release or
                    tx.get("generation")!=latest.get("router_generation") or plan.get("generation")!=latest.get("router_generation")):
                    raise UpdateError("RouterOS transaction mismatch")
            elif latest.get("scope") not in (None,"full") and request.get("router_ack") is True:
                raise UpdateError("independent Xray updates must use the confirmed RouterOS plan")
            candidate=web/"releases"/name/("config-"+self.mode+".json")
            sha=fingerprint(candidate,1024**2)["sha256"]
            field="config_sha256" if self.mode=="tproxy" else "socks_config_sha256"
            if sha!=request.get("sha256") or sha!=latest.get(field):
                raise UpdateError("candidate checksum mismatch")
            parsed=read_json(candidate);config_mode(parsed,self.mode)
            tags={n["tag"] for n in parsed["outbounds"] if n.get("protocol") in ("vless","hysteria")}
            inventory=[{k:n[k] for k in ("tag","name","source")} for n in latest["node_inventory"]]
            if not tags or len(inventory)!=len(tags) or {n["tag"] for n in inventory}!=tags:
                raise UpdateError("candidate inventory mismatch")
            ref={"sha256":sha,"release":name,"nodes":inventory,"router":target,**{k:latest[k] for k in
                ("router_generation","policy_sha256","sources_sha256","source_content_sha256")}}
            snapshot=web/"releases"/name/"policy.snapshot.json"
            if snapshot.exists():
                policy=read_json(snapshot)
                policy_sha=hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
                if policy_sha!=latest["policy_sha256"]:raise UpdateError("policy snapshot checksum mismatch")
                ref["policy_snapshot"]=policy
            elif latest.get("scope") not in (None,"full"):
                raise UpdateError("policy snapshot missing")
            if "xray_policy_sha256" in latest:ref["xray_policy_sha256"]=latest["xray_policy_sha256"]
            directory=self.state/"configs"
            directory.mkdir(mode=0o700,exist_ok=True)
            if directory.is_symlink(): raise UpdateError("invalid managed config directory")
            dest=directory/(sha+".json")
            if not dest.exists():
                stage=directory/(".stage-"+identifier)
                durable_copy(candidate,stage,1024**2)
                if fingerprint(stage,1024**2)["sha256"]!=sha: raise UpdateError("staged config hash mismatch")
                os.replace(stage,dest);stage=None;sync_dir(directory)
            if fingerprint(dest,1024**2)["sha256"]!=sha: raise UpdateError("managed config hash mismatch")
            assets=asset_dir(self.state,self.active,self.builtin)
            if sha!=self.cfg_sha:
                self.write_status(state="config-checking",core_ready=True,config_operation={"id":identifier,"result":"checking"})
                self.set_config(dest,ref)
                self.validate(assets)
                # Until the commit, status must NOT claim the candidate is live.
                self.config,self.config_ref,self.cfg_sha,self.metrics_overlay,self.metrics_enabled=before
                self.write_status(state="config-activating",core_ready=False,config_operation={"id":identifier,"result":"activating"})
                self.stop_core();stopped=True
                self.set_config(dest,ref)
                self.start_core(assets)
                self.probe_config(parsed)
                self.alive()
            else:
                self.set_config(dest,ref)
            ptr={"active":ref,"previous":before[1] if sha!=before[2] else old_ptr.get("previous")}
            # Immutable config + matching inventory, persisted across restarts.
            atomic_json(self.state/"config-active.json",ptr)
            self.write_status(state="running",core_ready=True,config_boot_fallback=False,
                config_operation={"id":identifier,"result":"applied","sha256":sha,"at":stamp()})
            announce("configuration applied")
            try: self.prune_configs(ptr)
            except OSError: pass
        except (UpdateError,OSError,ValueError,KeyError,TypeError,AttributeError,CoreExit) as e:
            if stopped: self.stop_core()
            self.config,self.config_ref,self.cfg_sha,self.metrics_overlay,self.metrics_enabled=before
            try:
                if stopped:
                    self.start_core(asset_dir(self.state,self.active,self.builtin))
                # Restore pointer if a failure occurred after its atomic write.
                if config_pointer(self.state)!=old_ptr:
                    if old_ptr: atomic_json(self.state/"config-active.json",old_ptr)
                    else: (self.state/"config-active.json").unlink(missing_ok=True)
                self.alive()
            except (UpdateError,OSError,CoreExit):
                self.write_status(state="error",core_ready=False,config_operation={"id":identifier,"result":"rollback-failed"})
                raise CoreExit()
            msg=str(e) if isinstance(e,UpdateError) else "configuration operation failed"
            self.write_status(state="running",core_ready=True,config_operation={"id":identifier,"result":"failed","error":msg,"at":stamp()})
            announce("configuration rejected; previous core retained")
            try: self.prune_configs(old_ptr)
            except OSError: pass
        finally:
            if stage is not None: stage.unlink(missing_ok=True)

    def loop(self):
        self.startup()
        self.prepare_active_indexes()
        # No network update during boot. Persist the last attempt across restarts.
        try:
            last = float(self.status.get("last_attempt_epoch",0))
        except (ValueError,TypeError): last = 0
        first = time.monotonic()+60
        while True:
            self.alive()
            apply=self.state/"config-apply.request.json"
            if apply.exists():
                try: request=read_json(apply)
                except (OSError,ValueError,UpdateError): request={}
                # Keep the request visible until the supervisor transaction
                # ends, including if the web process restarts mid-apply.
                try:self.apply_config(request)
                finally:apply.unlink(missing_ok=True)
                continue
            local = self.state/"refresh-local.request"
            remote = self.state/"refresh.request"
            requested = local if local.exists() else remote if remote.exists() else None
            try:
                override = self.state.parent/"web"/"geo-settings.json"
                path = override if override.exists() and "XGW_GEO_SETTINGS" not in os.environ and self.settings_file == SETTINGS else self.settings_file
                cfg = settings(path,self.default)
            except (OSError,ValueError,TypeError,UpdateError):
                if self.status.get("settings_error") != "invalid geo-settings":
                    self.write_status(settings_error="invalid geo-settings")
                    announce("invalid geo-settings; update paused; Xray continues")
                time.sleep(2); continue
            if self.status.get("settings_error"):
                self.write_status(settings_error=None)
            now = time.time()
            due = cfg["auto_update"] and time.monotonic()>=first and (last<=0 or now<last or now-last>=cfg["interval_seconds"])
            if requested or due:
                mode = "local" if requested == local else "remote"
                if requested: requested.unlink(missing_ok=True)
                last = now
                self.write_status(state="checking",core_ready=True,last_attempt=stamp(),last_attempt_epoch=last,
                    last_error=None,candidate_files={},failed_asset=None)
                self.update(mode,cfg)
            time.sleep(1)

def mounted_state(state):
    # The normal RouterOS / Docker deployment must persist the state on a
    # dedicated bind mount. Never populate a missing mount in the root image.
    parent = state.parent
    if not parent.is_dir() or parent.is_symlink(): return False
    target = str(parent.resolve()).replace(" ","\\040")
    return any(line.split()[4] == target for line in Path("/proc/self/mountinfo").read_text().splitlines())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("run","status","refresh","refresh-local"))
    args = parser.parse_args()
    os.umask(0o077)
    if args.command != "run":
        if not STATE.is_dir():
            print("XGW GEO: state unavailable",file=sys.stderr); return 1
        if args.command == "status":
            try: print(json.dumps(read_json(STATE/"status.json"),indent=2,ensure_ascii=True))
            except (OSError,ValueError,UpdateError): return 1
        else:
            (STATE/(args.command+".request")).touch(mode=0o600)
            print("XGW GEO: update requested")
        return 0
    m = None
    try:
        if not mounted_state(STATE): raise UpdateError("mount writable USB state at /state")
        STATE.mkdir(mode=0o700,exist_ok=True)
        if STATE.is_symlink(): raise UpdateError("invalid state directory")
        with (STATE/"lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def terminate(_signal, _frame): raise Stop()
            signal.signal(signal.SIGTERM,terminate); signal.signal(signal.SIGINT,terminate)
            m = Manager()
            m.write_status(state="starting",core_ready=False)
            web = None
            if os.environ.get("XGW_WEB_BIND"):
                try:
                    web = subprocess.Popen(["xgw-web","serve"])
                except OSError:
                    announce("web panel unavailable; core continues")
            try: m.loop()
            finally:
                stop_process(web)
                m.stop_core()
                try: m.write_status(state="stopped",core_ready=False)
                except OSError: pass
    except Stop: return 0
    except CoreExit:
        announce("Xray exited; container stopping"); return 1
    except (UpdateError,OSError,ValueError,TypeError):
        announce("startup failed; check state mount, geodata and config"); return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
