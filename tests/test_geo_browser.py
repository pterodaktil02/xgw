"""Coordinator regression tests; actual protobuf semantics are tested in Go."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
ROOT=Path(__file__).parent.parent
sys.path.insert(0,str(ROOT))
import geo_browser as g

def fixture(path,kind="geosite"):
    path.write_bytes(b"asset")
    sha=hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_suffix(".idx").write_text(json.dumps({"schema":1,"kind":kind,"sha256":sha,"size":5,
       "categories":[{"code":"fixture","count":1,"start":1,"end":5,"reverse":False}]}))
    return sha

class BrowserTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.path=self.root/"geosite.dat";self.sha=fixture(self.path);self.browser=g.GeoBrowser()

    def browse(self,**args):
        return self.browser.browse("geosite",self.path,"v1",args,self.sha)

    def test_index_binding(self):
        self.assertTrue(g.index_valid(self.path.with_suffix(".idx"),"geosite",self.sha,5))
        self.assertFalse(g.index_valid(self.path.with_suffix(".idx"),"geosite","0"*64,5))
        self.assertFalse(g.index_valid(self.path.with_suffix(".idx"),"geosite",self.sha,6))
        self.path.with_suffix(".idx").unlink()
        with self.assertRaises(g.GeoBusy):self.browse()

    def test_reverse_cache_and_normalization(self):
        def native(kind,path,idx,sha,req):
            self.assertEqual(req["match"],"www.example.org")
            self.assertTrue(req["all"])
            return {"items":[{"code":"a"},{"code":"b"}]}
        with patch.object(self.browser,"_native",side_effect=native) as call:
            self.assertEqual(self.browse(action="reverse",match="WWW.Example.org.",limit=1)["items"],[{"code":"a"}])
            self.assertEqual(self.browse(action="reverse",match="www.example.org",offset=1,limit=1)["items"],[{"code":"b"}])
            self.assertEqual(call.call_count,1)
            other=self.browser.browse("geosite",self.path,"v2",{"action":"reverse","match":"www.example.org"},self.sha)
            self.assertEqual(other["total"],2)
            self.assertEqual(call.call_count,2)

    def test_validation(self):
        for args in ({"limit":101},{"limit":True},{"offset":-1},{"action":"reverse","match":"https://example.org"},
                     {"action":"reverse","match":""},{"action":"unknown"}):
            with self.subTest(args=args),self.assertRaises(g.GeoBrowseError):self.browse(**args)
        self.browser.lock.acquire()
        try:
            with self.assertRaises(g.GeoBusy):self.browse()
            self.assertEqual(self.browse(action="version"),{})
        finally:self.browser.lock.release()

    def test_native_arguments_no_shell(self):
        p=type("Result",(),{"returncode":0,"stdout":'{"items":[],"total":0}',"stderr":""})()
        with patch.object(g.subprocess,"run",return_value=p) as run:
            self.browse(action="records",category="bytedance-ai-!cn")
        args,kw=run.call_args
        self.assertIn("query",args[0])
        self.assertEqual(json.loads(kw["input"])["category"],"bytedance-ai-!cn")
        self.assertFalse(kw.get("shell",False))

class StoreTests(unittest.TestCase):
    def test_active_generation_during_index_and_after_switch(self):
        spec=importlib.util.spec_from_file_location("xgw_web_geo",ROOT/"web-panel.py")
        w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);geo=root/"geo";geo.mkdir()
            store=w.Store(root/"web",geo,root/"config.json",ROOT)
            def generation(label):
                name="gen-"+label*32
                target=geo/name;target.mkdir()
                sha=fixture(target/"geosite.dat")
                return name,sha
            first,sha=generation("a");second,_=generation("b")
            status={"state":"running","core_ready":True,"active":first,"files":{"geosite":{"sha256":sha}}}
            w.atomic(geo/"status.json",status)
            data={"kind":"geosite","action":"version"}
            result=store.browse_geo(data)
            w.atomic(geo/"status.json",{**status,"state":"indexing"})
            self.assertEqual(store.browse_geo(data)["version"],result["version"])
            w.atomic(geo/"status.json",{**status,"state":"activating","core_ready":False})
            with self.assertRaises(w.Fault):store.browse_geo(data)
            w.atomic(geo/"status.json",{**status,"active":second})
            with self.assertRaises(w.Fault) as ctx:store.browse_geo({**data,"version":result["version"]})
            self.assertEqual(ctx.exception.code,"geo_changed")
            self.assertNotEqual(store.browse_geo(data)["version"],result["version"])
            self.assertFalse((store.state/"policy.json").exists())
            with self.assertRaises(w.Fault):store.browse_geo({"kind":"../../etc/passwd"})
