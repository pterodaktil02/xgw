import contextlib
import hashlib
import importlib.util
import io
import json
import os
from unittest.mock import patch
from pathlib import Path
import tempfile
import time
import unittest

ROOT=Path(__file__).parent.parent
spec=importlib.util.spec_from_file_location('xgw_geo',ROOT/'geo-manager.py')
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
def sha(b): return hashlib.sha256(b).hexdigest()

class Child:
    def poll(self): return None

class FakeManager(g.Manager):
    """No network or Xray dependency; deterministic injected core/downloader."""
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.starts=[]; self.downloads=[]; self.validations=[]; self.fail_validate=False
        self.fail_start=False; self.fail_download=False; self.bad_hash=False
        self.payloads={'geoip':b'new geoip','geosite':b'new geosite'}
    def prepare_indexes(self,directory,info,reuse=None,reuse_info=None):
        self.index_calls=getattr(self,"index_calls",[])
        self.index_calls.append((directory,dict(info)))
        if getattr(self,"fail_index",False):
            raise g.UpdateError("Geo index failed")
        for kind in g.KINDS:
            path=directory/(kind+".idx")
            if not path.exists():
                g.atomic_json(path,{"schema":1,"kind":kind,"sha256":info[kind]["sha256"],"size":info[kind]["size"],
                    "categories":[{"code":"fixture","start":0,"end":info[kind]["size"],"count":0,"reverse":False}]})
    def validate(self,directory,tags=None):
        self.validations.append((directory,tags))
        if self.fail_validate: raise g.UpdateError('Xray rejected test category')
    def start_core(self,directory):
        self.starts.append(directory)
        if self.fail_start and directory.name.startswith("gen-"):
            self.core=None
            raise g.UpdateError('core failed')
        self.core=Child()
    def stop_core(self): self.core=None
    def download(self,url,dest,limit):
        self.downloads.append(url)
        if self.fail_download: raise g.UpdateError('source unavailable')
        kind='geoip' if '/geoip/' in url else 'geosite'
        data=self.payloads[kind]
        if url.endswith('sha256sum'):
            data=(('0'*64 if self.bad_hash else sha(data))+'  asset.dat\n').encode()
        dest.write_bytes(data)

class GeoTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.state=self.root/'state';self.state.mkdir()
        self.builtin=self.root/'builtin';self.builtin.mkdir()
        self.imp=self.root/'geo-import';self.imp.mkdir()
        self.config=self.root/'config.json';self.config.write_text('{}')
        self.setfile=self.root/'settings.json'
        self.default=ROOT/'geo-settings.example.json'
        for k in g.KINDS: (self.builtin/(k+'.dat')).write_bytes(('old '+k).encode())
        self.cfg=g.settings(self.setfile,self.default)
        self.m=self.new()
        self.log=io.StringIO()
        cm=contextlib.redirect_stdout(self.log);cm.__enter__();self.addCleanup(cm.__exit__,None,None,None)
        self.m.startup()
    def new(self):
        return FakeManager(self.state,self.builtin,self.config,self.setfile,self.default,self.imp)
    def ptr(self): return g.state_ptr(self.state)
    def test_status_cli_ascii_preserves_unicode(self):
        import sys
        payload={"node":"Швеция 🏳️"}
        g.atomic_json(self.state/"status.json",payload)
        with patch.object(g,"STATE",self.state), patch.object(g.os,"umask"), patch.object(sys,"argv",["xgw-geo","status"]), patch("builtins.print") as show:
            self.assertEqual(g.main(),0)
        text=show.call_args.args[0]
        self.assertTrue(text.isascii())
        self.assertEqual(json.loads(text),payload)

    def test_metrics_overlay_for_legacy_readonly_config(self):
        before=self.config.read_bytes()
        with patch.dict(os.environ,{'XGW_WEB_BIND':'0.0.0.0'}):
            m=self.new()
        self.assertTrue(m.metrics_enabled)
        self.assertEqual(g.read_json(m.metrics_overlay),{'metrics':g.METRICS})
        self.assertEqual(m.core_args(),['-config',str(self.config),'-config',str(m.metrics_overlay)])
        m.startup()
        self.assertTrue(m.status['metrics_enabled'])
        self.assertEqual(self.config.read_bytes(),before)
    def candidate(self,title="New",mode="socks",ident="a"):
        web=self.state.parent/"web";web.mkdir(exist_ok=True)
        name="release-"+ident*32
        loc=web/"releases"/name;loc.mkdir(parents=True,exist_ok=True)
        ins=[{"tag":"probe-socks","listen":"127.0.0.1","port":1080,"protocol":"socks"}]
        if mode=="tproxy":ins.append({"tag":"lan-tproxy","listen":"0.0.0.0","port":12345,"protocol":"tunnel"})
        cfg={"inbounds":ins,"metrics":g.METRICS,"outbounds":[{"tag":"node-1","protocol":"vless","settings":{"test":title}}]}
        path=loc/("config-"+mode+".json");path.write_text(json.dumps(cfg))
        checksum=sha(path.read_bytes())
        payload={"release":name,"node_inventory":[{"tag":"node-1","name":title,"source":"Test"}],
            "config_sha256":checksum,"socks_config_sha256":checksum,"router_generation":"abc",
            "policy_sha256":"p","sources_sha256":"s","source_content_sha256":"c"}
        g.atomic_json(web/"latest.json",payload)
        return {"id":ident*32,"mode":mode,"expected_sha256":self.m.cfg_sha,"release":name,
                "sha256":checksum,"created":time.time(),"router_ack":False}

    def test_managed_apply_persists_config_and_names(self):
        seed=self.config.read_bytes()
        req=self.candidate()
        with patch.object(self.m,"probe_config") as probe:
            self.m.apply_config(req)
        probe.assert_called_once()
        ref=g.config_pointer(self.state)["active"]
        self.assertEqual(ref["sha256"],req["sha256"])
        self.assertEqual(ref["nodes"][0]["name"],"New")
        self.assertEqual(self.m.status["config_operation"]["result"],"applied")
        self.assertEqual(self.config.read_bytes(),seed)
        self.assertEqual(len(self.m.starts),2)
        n=self.new();n.startup()
        self.assertEqual(n.cfg_sha,req["sha256"])
        self.assertEqual(n.config_ref,ref)
        self.assertEqual(n.status["managed_config"],ref)

    def test_managed_failed_probe_restores_previous(self):
        req=self.candidate()
        with patch.object(self.m,"probe_config",side_effect=g.UpdateError("no working proxy")):
            self.m.apply_config(req)
        self.assertEqual(self.m.cfg_sha,sha(self.config.read_bytes()))
        self.assertTrue(self.m.status["core_ready"])
        self.assertEqual(self.m.status["config_operation"]["result"],"failed")
        self.assertEqual(g.config_pointer(self.state),{})
        self.assertEqual(len(self.m.starts),3)

    def test_managed_validation_failure_keeps_core(self):
        req=self.candidate()
        self.m.fail_validate=True
        self.m.apply_config(req)
        self.assertEqual(len(self.m.starts),1)
        self.assertEqual(self.m.status["config_operation"]["result"],"failed")
        self.assertEqual(g.config_pointer(self.state),{})

    def test_managed_same_config_no_restart(self):
        req=self.candidate()
        with patch.object(self.m,"probe_config"):
            self.m.apply_config(req)
        req=self.candidate(ident="b")
        with patch.object(self.m,"probe_config") as p:
            self.m.apply_config(req)
        p.assert_not_called()
        self.assertEqual(len(self.m.starts),2)
        self.assertEqual(self.m.status["config_operation"]["result"],"applied")

    def test_managed_checksum_and_router_guard(self):
        req=self.candidate();req["sha256"]="0"*64
        self.m.apply_config(req)
        self.assertEqual(len(self.m.starts),1)
        self.assertEqual(self.m.status["config_operation"]["result"],"failed")
        self.m.mode="tproxy"
        req=self.candidate(mode="tproxy",ident="b")
        self.m.apply_config(req)
        self.assertEqual(len(self.m.starts),1)
        self.assertEqual(self.m.status["config_operation"]["result"],"failed")
        g.atomic_json(self.state.parent/"web"/"confirmed-plan.json",{"generation":"abc","schema":4})
        with patch.object(self.m,"probe_config"):
            self.m.apply_config(req)
        self.assertEqual(self.m.status["config_operation"]["result"],"applied")

    def test_configured_target_guard_schema5(self):
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        g.atomic_json(self.root/'router-settings.json',target)
        self.m.mode='tproxy'
        req=self.candidate(mode='tproxy')
        web=self.state.parent/'web'
        item=g.read_json(web/'latest.json')
        item['router']=target
        g.atomic_json(web/'latest.json',item)
        g.atomic_json(web/'confirmed-plan.json',{'generation':'abc','schema':5,'router':{**target,'container_name':'different'}})
        with patch.object(self.m,'probe_config') as probe:
            self.m.apply_config(req)
        probe.assert_not_called()
        self.assertEqual(self.m.status['config_operation']['result'],'failed')
        g.atomic_json(web/'confirmed-plan.json',{'generation':'abc','schema':5,'router':target})
        with patch.object(self.m,'probe_config') as probe:
            self.m.apply_config(req)
        probe.assert_called_once()
        self.assertEqual(self.m.status['config_operation']['result'],'applied')
        self.assertEqual(self.m.status['managed_config']['router'],target)

    def test_scoped_xray_apply_persists_policy_and_rejects_router_ack(self):
        self.m.mode='tproxy';req=self.candidate(mode='tproxy')
        web=self.state.parent/'web';item=g.read_json(web/'latest.json')
        policy={'rules':[],'strategy':'leastPing'}
        policy_sha=hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        item.update(scope='nodes',policy_sha256=policy_sha)
        g.atomic_json(web/'latest.json',item);g.atomic_json(web/'releases'/item['release']/'policy.snapshot.json',policy)
        g.atomic_json(web/'confirmed-plan.json',{'generation':'different','schema':4})
        with patch.object(self.m,'probe_config') as probe:
            self.m.apply_config({**req,'router_ack':True});probe.assert_not_called()
            self.m.apply_config(req);probe.assert_not_called()
        g.atomic_json(web/'confirmed-plan.json',{'generation':'abc','schema':4})
        with patch.object(self.m,'probe_config') as probe:
            self.m.apply_config(req);probe.assert_called_once()
        self.assertEqual(self.m.status['managed_config']['policy_snapshot'],policy)
        self.assertEqual(g.config_pointer(self.state)['active']['policy_snapshot'],policy)

    def test_router_scoped_apply_requires_exact_transaction(self):
        self.m.mode='tproxy';req=self.candidate(mode='tproxy')
        web=self.state.parent/'web';item=g.read_json(web/'latest.json')
        policy={};policy_sha=hashlib.sha256(b'{}').hexdigest();router_release='release-'+'d'*32
        item.update(scope='router',router_release=router_release,policy_sha256=policy_sha)
        g.atomic_json(web/'latest.json',item);g.atomic_json(web/'releases'/item['release']/'policy.snapshot.json',policy)
        g.atomic_json(web/'router-latest.json',{'release':router_release,'generation':'abc'})
        g.atomic_json(web/'router-transaction.json',{'release':router_release,'generation':'abc','phase':'started'})
        with patch.object(self.m,'probe_config') as probe:
            self.m.apply_config({**req,'router_ack':True});probe.assert_not_called()
            g.atomic_json(web/'router-transaction.json',{'release':router_release,'generation':'abc','phase':'prepared'})
            self.m.apply_config({**req,'router_ack':True});probe.assert_called_once()
        self.assertEqual(self.m.status['config_operation']['result'],'applied')

    def test_managed_corrupt_config_boot_fallback(self):
        req=self.candidate()
        with patch.object(self.m,"probe_config"):
            self.m.apply_config(req)
            req2=self.candidate(title="Second",ident="b")
            self.m.apply_config(req2)
        self.assertEqual(g.config_pointer(self.state)["previous"]["sha256"],req["sha256"])
        self.m.config.write_text("corrupted")
        n=self.new();n.startup()
        self.assertEqual(n.cfg_sha,req["sha256"])
        self.assertEqual(n.status["managed_config"]["nodes"][0]["name"],"New")
        self.assertTrue(n.status["config_boot_fallback"])

    def test_daily_defaults_settings(self):
        self.assertEqual(self.cfg['interval_seconds'],86400)
        self.assertTrue(self.cfg['auto_update'])
        self.setfile.write_text(json.dumps({'auto_update':False,'geoip':{'url':'https://mirror.test/x','checksum_url':None}}))
        c=g.settings(self.setfile,self.default)
        self.assertFalse(c['auto_update']);self.assertIsNone(c['geoip']['checksum_url'])
        self.setfile.write_text(json.dumps({'geoip':{'url':'https://mirror.test/x'}}))
        with self.assertRaises(g.UpdateError):g.settings(self.setfile,self.default)
        self.setfile.write_text(json.dumps({'geoip':{'url':'http://mirror.test/x','checksum_url':None}}))
        with self.assertRaises(g.UpdateError):g.settings(self.setfile,self.default)
    def test_boot_no_download_and_update(self):
        self.assertEqual(self.m.downloads,[])
        self.assertEqual(self.ptr(),{'active':'builtin','previous':'builtin'})
        self.m.update('remote',self.cfg)
        p=self.ptr()
        self.assertRegex(p['active'],g.GEN)
        self.assertEqual(p['previous'],'builtin')
        self.assertEqual(len(self.m.starts),2)
        self.assertEqual(self.m.status['last_result'],'updated')
        self.assertEqual(self.m.status['files']['geoip']['checksum'],'verified')
        self.assertEqual(self.m.status['files']['geosite']['sha256'],sha(b'new geosite'))
        self.assertEqual(self.m.validations[-1][1],{'geoip':'private','geosite':'cn'})
        self.assertEqual((self.state/p['active']/'geoip.dat').read_bytes(),b'new geoip')
        self.assertEqual((self.builtin/'geoip.dat').read_bytes(),b'old geoip')
        n=self.new(); n.startup()
        self.assertEqual(n.active,p['active'])
    def test_unchanged_no_restart_no_data_download(self):
        self.m.update('remote',self.cfg); p=self.ptr(); old_start=len(self.m.starts)
        self.m.downloads.clear()
        self.m.update('remote',self.cfg)
        self.assertEqual(self.ptr(),p)
        self.assertEqual(len(self.m.starts),old_start)
        self.assertEqual(len(self.m.downloads),2)
        self.assertTrue(all(u.endswith('sha256sum') for u in self.m.downloads))
        self.assertEqual(self.m.status['last_result'],'unchanged')
    def test_index_failure_preserves_active_generation(self):
        self.m.fail_index=True
        self.m.update("remote",self.cfg)
        self.assertEqual(self.ptr()["active"],"builtin")
        self.assertEqual(len(self.m.starts),1)
        self.assertEqual(self.m.status["failed_asset"],"indexing")
        self.assertTrue(self.m.status["core_ready"])
        self.assertFalse(any(self.state.glob("stage-*")))

    def test_generation_contains_both_indexes_before_switch(self):
        self.m.update("remote",self.cfg)
        gen=self.state/self.ptr()["active"]
        for kind in g.KINDS:
            idx=gen/(kind+".idx")
            data=g.read_json(idx)
            self.assertEqual(data["sha256"],sha((gen/(kind+".dat")).read_bytes()))
        self.assertEqual(self.m.status["last_result"],"updated")

    def test_native_manager_index_reuse_and_restart(self):
        # Exercise the actual prepare_indexes implementation, with a simulated
        # native process (unit tests do not require a Go toolchain).
        old=self.builtin
        info=g.facts(old)
        stage=self.state/"candidate";stage.mkdir()
        for kind in g.KINDS:
            (stage/(kind+".dat")).write_bytes((old/(kind+".dat")).read_bytes())
        calls=[]
        class Done:
            returncode=0
            def poll(self):return 0
        def native(args,**kw):
            kind,dat,idx=args[-3:]
            data=Path(dat).read_bytes()
            calls.append(kind)
            g.atomic_json(Path(idx),{"schema":1,"kind":kind,"sha256":sha(data),"size":len(data),
                "categories":[{"code":"fixture","start":0,"end":len(data),"count":0,"reverse":False}]})
            return Done()
        with patch.object(g.subprocess,"Popen",side_effect=native):
            g.Manager.prepare_indexes(self.m,old,info)
            self.assertEqual(calls,["geoip","geosite"])
            g.Manager.prepare_indexes(self.m,old,info)
            self.assertEqual(len(calls),2)
            (stage/"geosite.dat").write_bytes(b"changed")
            g.Manager.prepare_indexes(self.m,stage,g.facts(stage),old,info)
            self.assertEqual(calls,["geoip","geosite","geosite"])
    def test_bad_checksum_and_download_preserve(self):
        for failure in ('bad_hash','fail_download','fail_validate'):
            setattr(self.m,failure,True)
            self.m.update('remote',self.cfg)
            self.assertEqual(self.ptr()['active'],'builtin')
            self.assertEqual(self.m.status['last_result'],'failed')
            self.assertEqual(len(self.m.starts),1)
            self.assertFalse(any(self.state.glob('stage-*')))
            setattr(self.m,failure,False)
    def test_failed_runtime_rollback(self):
        self.m.fail_start=True
        self.m.update('remote',self.cfg)
        self.assertEqual(self.ptr()['active'],'builtin')
        self.assertEqual(self.m.starts[-1],self.builtin)
        self.assertEqual(self.m.status['last_result'],'failed')
        self.assertTrue(self.m.status['core_ready'])
        self.assertFalse(any(self.state.glob('gen-*')))
    def test_keep_only_two_generations_recover_corrupt(self):
        paths=[]
        for i in range(3):
            self.m.payloads={'geoip':str(i).encode(),'geosite':str(i+5).encode()}
            self.m.update('remote',self.cfg)
            paths.append(self.ptr()['active'])
        self.assertFalse((self.state/paths[0]).exists())
        self.assertTrue((self.state/paths[1]).exists())
        (self.state/paths[2]/'geoip.dat').write_bytes(b'corrupted')
        n=self.new();n.startup()
        self.assertEqual(n.active,paths[1])
        self.assertTrue(n.status['startup_fallback'])
    def test_local_import_explicit_unverified(self):
        for k in g.KINDS: (self.imp/(k+'.dat')).write_bytes(('manual '+k).encode())
        self.m.update('local',self.cfg)
        self.assertEqual(self.m.downloads,[])
        self.assertEqual(self.m.status['files']['geoip']['checksum'],'not provided')
        p=self.ptr()
        (self.imp/'geoip.dat.sha256sum').write_text('0'*64)
        self.m.update('local',self.cfg)
        self.assertEqual(self.ptr(),p)
        self.assertEqual(self.m.status['last_result'],'failed')
    def test_config_modified_before_apply(self):
        self.config.write_text('{"different":true}')
        self.m.update('remote',self.cfg)
        self.assertEqual(self.ptr()['active'],'builtin')
        self.assertEqual(len(self.m.starts),1)
    def test_size_and_checksum_parser(self):
        path=self.root/'tiny';path.write_bytes(b'abc')
        with self.assertRaises(g.UpdateError):g.fingerprint(path,2)
        path.write_text('a'*64+'  foo\n'+'b'*64+'  bar\n')
        with self.assertRaises(g.UpdateError):g.checksum(path)
    def test_native_update_conflict(self):
        self.config.write_text('{"geodata":{}}')
        with self.assertRaises(g.UpdateError): self.new()

if __name__=='__main__':unittest.main()
