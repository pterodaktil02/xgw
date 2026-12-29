"""Small Python coordinator for the native xgw-geodata reader (no DB parsing)."""
from collections import OrderedDict
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import threading

MAX_BYTES=128*1024**2
MAX_INDEX=8*1024**2
SCHEMA=1
MAX_CATEGORIES=12000

class GeoBrowseError(ValueError): pass
class GeoBusy(GeoBrowseError): pass

def index_path(path):
    return path.with_suffix(".idx")

def asset_signature(path):
    st=path.stat()
    if path.is_symlink() or not path.is_file() or not 0<st.st_size<=MAX_BYTES:
        raise GeoBrowseError("Geo-база отсутствует или имеет недопустимый размер")
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def binary():
    return os.environ.get("XGW_GEODATA_BIN","xgw-geodata")

def index_valid(path,kind,sha,size):
    """Used by the supervisor only. Never hash/read .dat on each UI request."""
    try:
        if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=MAX_INDEX:return False
        obj=json.loads(path.read_bytes())
        if obj["schema"]!=SCHEMA or obj["kind"]!=kind or obj["sha256"]!=sha or obj["size"]!=size:return False
        cats=obj["categories"]
        if not isinstance(cats,list) or not 0<len(cats)<=MAX_CATEGORIES:return False
        prev=""
        for c in cats:
            code=c["code"]
            if not isinstance(code,str) or code<=prev or not 0<=c["start"]<c["end"]<=size or not 0<=c["count"]<=c["end"]-c["start"]:return False
            prev=code
        return True
    except (OSError,ValueError,TypeError,KeyError):return False

def normalize_match(kind,value):
    if not value:return ""
    if kind=="geoip":
        try:return str(ipaddress.ip_address(value))
        except ValueError as exc:raise GeoBrowseError("Введите один IPv4 или IPv6 адрес без маски") from exc
    try:
        host=value.rstrip(".").encode("idna").decode("ascii").lower()
        if len(host)>253 or not all(re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?",p) for p in host.split(".")):
            raise ValueError()
        return host
    except (ValueError,UnicodeError) as exc:raise GeoBrowseError("Введите доменное имя без URL и порта") from exc

class GeoBrowser:
    def __init__(self):
        self.lock=threading.Lock()
        self.reverse_cache=OrderedDict()

    def browse(self,kind,path,version,request,sha256):
        if request.get("action")=="version":return {}
        if not self.lock.acquire(blocking=False):
            raise GeoBusy("Geo-база занята другим поиском. Повторите запрос.")
        try:return self._browse(kind,path,version,request,sha256)
        finally:self.lock.release()

    def _browse(self,kind,path,version,request,sha256):
        if kind not in ("geoip","geosite"):raise GeoBrowseError("Неизвестный тип Geo-базы")
        action=request.get("action","categories")
        if action not in ("categories","records","reverse"):raise GeoBrowseError("Неизвестная операция")
        offset,limit=request.get("offset",0),request.get("limit",50)
        if type(offset) is not int or type(limit) is not int or not 0<=offset<=10_000_000 or not 1<=limit<=100:
            raise GeoBrowseError("Недопустимый диапазон выдачи")
        query,match,category=(request.get(k,"") for k in ("query","match","category"))
        if any(not isinstance(v,str) or len(v)>512 or any(ord(c)<32 for c in v) for v in (query,match,category)):
            raise GeoBrowseError("Некорректный запрос")
        query,match,category=query.strip().lower(),normalize_match(kind,match.strip()),category.strip().lower()
        if action=="reverse" and not match:raise GeoBrowseError("Введите домен или IP для поиска")
        signature=asset_signature(path)
        idx=index_path(path)
        if not idx.is_file():raise GeoBusy("Индекс Geo-базы ещё не готов. Повторите запрос.")
        if not isinstance(sha256,str) or not re.fullmatch(r"[0-9a-f]{64}",sha256):raise GeoBusy("Неизвестна контрольная сумма активной базы")
        request={"action":action,"query":query,"match":match,"category":category,"offset":offset,"limit":limit}
        # Only two compact lists of matching categories. Paging never re-scans the file.
        key=(kind,version,signature,idx.stat().st_mtime_ns,sha256,match)
        if action=="reverse":
            if key not in self.reverse_cache:
                req={**request,"query":"","offset":0,"all":True}
                result=self._native(kind,path,idx,sha256,req)
                self.reverse_cache[key]=result["items"]
                while len(self.reverse_cache)>2:self.reverse_cache.popitem(last=False)
            self.reverse_cache.move_to_end(key)
            rows=[r for r in self.reverse_cache[key] if query in r["code"]]
            result={"items":rows[offset:offset+limit],"total":len(rows),"offset":offset,"limit":limit}
        else:
            result=self._native(kind,path,idx,sha256,request)
            if action=="records" and kind=="geosite":
                for row in result["items"]:row.setdefault("attributes",[])
        if asset_signature(path)!=signature:raise GeoBusy("Geo-база изменилась. Повторите запрос.")
        return result

    @staticmethod
    def _native(kind,path,idx,sha,request):
        try:
            p=subprocess.run([binary(),"query",kind,str(path),str(idx),sha],
                input=json.dumps(request),text=True,capture_output=True,timeout=60,
                env={**os.environ,"GOMAXPROCS":"1","GOMEMLIMIT":"64MiB"})
        except subprocess.TimeoutExpired as exc:raise GeoBusy("Поиск занял слишком много времени. Повторите запрос.") from exc
        except OSError as exc:raise GeoBusy("Нативный Geo-компонент недоступен") from exc
        if p.returncode:
            # Do not publish arbitrary contents of the local asset in API errors.
            if "category not found" in p.stderr:raise GeoBrowseError("Категория отсутствует в активной Geo-базе")
            if "index" in p.stderr:raise GeoBusy("Индекс Geo-базы недоступен или несовместим")
            raise GeoBrowseError("Не удалось прочитать Geo-базу или выражение")
        try:
            if len(p.stdout)>MAX_INDEX:raise ValueError()
            return json.loads(p.stdout)
        except ValueError as exc:raise GeoBrowseError("Некорректный ответ Geo-компонента") from exc
