import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from telemetry import Traffic, nft_counters, outbound_counters, deltas
from release_check import select_release, fetch_command

class TrafficTests(unittest.TestCase):
    def test_nft_json(self):
        def item(name, ip, n):
            return {"set":{"name":name,"elem":[{"elem":{"val":ip,"counter":{"packets":1,"bytes":n}}}]}}
        self.assertEqual(nft_counters({"nftables":[item("client_up","192.0.2.1",12),item("client_down","192.0.2.2",27)]}),
                         {"192.0.2.1":(12,0),"192.0.2.2":(0,27)})
        with self.assertRaises(ValueError):nft_counters({"nftables":[]})
    def test_xray_metrics(self):
        v={"stats":{"outbound":{"node-1":{"uplink":1,"downlink":4},"node-2":{"uplink":2,"downlink":5},"direct":{"uplink":3,"downlink":6}}}}
        self.assertEqual(outbound_counters(v,{"node-1":"node-a","node-2":"node-a","direct":"direct"}),{"node-a":(3,9),"direct":(3,6)})
        with self.assertRaises(ValueError):outbound_counters({},{"direct":"direct"})
    def test_reset_and_history(self):
        self.assertEqual(deltas({"one":(10,30)},{"one":(2,35)}),{"one":(0,5)})
        with tempfile.TemporaryDirectory() as d:
            t=Traffic(Path(d)/"traffic.sqlite3",None)
            t.sample("client","first",{"192.0.2.1":(100,300)},1)
            t.sample("client","first",{"192.0.2.1":(200,500)},6)
            self.assertEqual(t.live["client"]["192.0.2.1"],[160,320])
            t.sample("client","second",{"192.0.2.1":(99999,99999)},11)
            self.assertEqual(t.health["client"],"warming")
            t.flush(18000)
            with patch("telemetry.time.time",return_value=18001):
                for period in ("hour","month"):
                    r=t.report(period)
                    self.assertTrue(r["history_ok"])
                    self.assertEqual(r["client"]["total"],[100,200])
                    self.assertIsNone(r["client"]["rate"])
            with patch("telemetry.time.time",return_value=18000+31*86400):
                self.assertEqual(t.report("month")["client"]["total"],[0,0])

class ReleaseTests(unittest.TestCase):
    def test_prereleases_numeric_and_assets(self):
        import hashlib
        from release_check import SCRIPT_NAMES
        tag="v0.9.10"
        data=json.dumps({"schema":2,"tag":tag,"image_digest":"sha256:"+"d"*64,"image_id":"c"*64,"scripts":{name:{"sha512":"a"*128,"size":123} for name in SCRIPT_NAMES}}).encode()
        def release(v,draft=False,assets=True):
            return {"tag_name":"v"+v,"draft":draft,"prerelease":True,"immutable":True,"assets":[{"name":"update.rsc","size":123},{"name":f"xgw-{v}-arm64-install.zip"},{"name":"release-integrity.json","size":len(data),"digest":"sha256:"+hashlib.sha256(data).hexdigest()}] if assets else []}
        r=select_release([release("0.9.2"),release("0.9.10"),release("99.0.0",True),release("1.0.0",assets=False)],lambda t:data)
        self.assertEqual(r["available"],"0.9.10")
        self.assertTrue(r["newer"] and r["beta"] and r["immutable"])
        self.assertIn("https://raw.githubusercontent.com/pterodaktil02/xgw/v0.9.10/update.rsc",r["command"])
        self.assertIn("check-certificate=yes",r["command"])
        self.assertIsNone(select_release([release("0.9.1")])["command"])
        self.assertIsNone(select_release([release("0.9.10")],lambda t:data+b" ")["command"])
        self.assertIsNone(select_release([release("0.9.10")])["command"])
        with self.assertRaises(ValueError):fetch_command('v1";bad',"update.rsc","a"*128,123)
