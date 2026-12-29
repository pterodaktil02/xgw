import hashlib
import base64
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import ssl
import tempfile
import threading
import time
from urllib.parse import quote
import unittest
from unittest.mock import patch

ROOT=Path(__file__).parent.parent
spec=importlib.util.spec_from_file_location('xgw_web',ROOT/'web-panel.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
from policy_model import ordered_rules, editable_policy
from router_policy import make_plan

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.state=self.root/'web'
        self.geo=self.root/'geo';self.geo.mkdir()
        self.config=self.root/'config.json'
        self.config.write_text(json.dumps({'inbounds':[],'outbounds':[{'tag':'node-1','protocol':'vless','settings':{'id':'PRIVATE'}}],'routing':{'rules':[]}}))
        self.store=w.Store(self.state,self.geo,self.config,ROOT)
    def test_upgrade_invalidates_old_report(self):
        w.atomic(self.state/"confirmed-plan.json",self.store.router_plan(self.store.policy()))
        w.atomic(self.state/"router-observed.json",{"gate_enabled":True})
        self.store.startup_version()
        self.assertFalse((self.state/"router-observed.json").exists())
        self.assertTrue((self.state/"upgrade-pending.json").exists())
        self.store.record_router_status("XGW-STATUS|true\nXGW-END")
        self.assertFalse((self.state/"upgrade-pending.json").exists())
        self.store.startup_version()
        self.assertTrue((self.state/"router-observed.json").exists())

    def test_management_address_and_port(self):
        env={'XGW_WEB_BIND':'0.0.0.0','XGW_WEB_ALLOW':'10.42.0.0/16,192.168.89.2','XGW_WEB_PORT':'9443'}
        bind,port,nets=w.management_settings(env)
        self.assertEqual((bind,port),('0.0.0.0',9443))
        self.assertEqual([str(n) for n in nets],['10.42.0.0/16','192.168.89.2/32'])
        for bad in ('0.0.0.0/0','224.0.0.0/4','8.8.8.8',''):
            with self.assertRaises(ValueError):w.management_settings({**env,'XGW_WEB_ALLOW':bad})
        self.assertEqual(str(w.management_settings({**env,'XGW_WEB_ALLOW':'8.8.8.8','XGW_WEB_ALLOW_PUBLIC':'yes'})[2][0]),'8.8.8.8/32')
        with self.assertRaises(ValueError):w.management_settings({**env,'XGW_WEB_PORT':'12345'})

    def test_configured_router_fresh_policy_off_and_inventory(self):
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        w.atomic(self.root/'router-settings.json',target)
        store=w.Store(self.state,self.geo,self.config,ROOT)
        state=store.current()
        self.assertEqual(state['policy']['service'],{'mode':'off','clients':[]})
        self.assertEqual(state['router_target'],target)
        self.assertIn('interface="office-lan"',state['router_commands']['devices'])

    def test_subscription_manual_cooldown(self):
        self.store.save_sources('hy2://synthetic@node.example.test#One')
        with patch.object(threading.Thread,'start'):
            self.store.request_source_refresh()
            self.store.job={'state':'ready'}
            with self.assertRaises(w.Fault) as ctx:self.store.request_source_refresh()
            self.assertEqual(ctx.exception.status,429)
            self.assertEqual(ctx.exception.code,'subscription_cooldown')
            self.store.last_manual_refresh-=31
            self.store.request_source_refresh()

    def test_password_cli_ascii_for_winbox(self):
        import sys
        with patch.object(w,"STATE",self.state), patch.object(w,"ensure_state"), patch.object(w.os,"umask"), patch.object(sys,"argv",["xgw-web","password"]), patch.object(w.getpass,"getpass",side_effect=["test-only-credential"]*2) as ask, patch("builtins.print") as show:
            self.assertEqual(w.main(),0)
        self.assertTrue(all(call.args[0].isascii() for call in ask.call_args_list))
        self.assertTrue(all(call.args[0].isascii() for call in show.call_args_list))
        self.assertTrue(w.password_ok(w.read(self.state/"auth.json"),"test-only-credential"))

    def test_password_hash_and_revocation(self):
        w.atomic(self.state/'auth.json',w.password_record('test-only-credential'))
        self.assertNotIn('test-only-credential',(self.state/'auth.json').read_text())
        a=w.Auth(self.state);sid,item=a.login('127.0.0.1','test-only-credential')
        self.assertEqual(a.session(sid)['csrf'],item['csrf'])
        w.atomic(self.state/'auth.json',w.password_record('rotated-test-password'))
        with self.assertRaises(w.Fault):a.session(sid)
    def test_change_password_and_access_plan(self):
        w.atomic(self.state/'auth.json',w.password_record('test-only-credential'))
        a=w.Auth(self.state)
        sid,_=a.login('127.0.0.1','test-only-credential')
        second,_=a.login('127.0.0.2','test-only-credential')
        for current,new in [('bad','new-pass'),('test-only-credential','short')]:
            with self.assertRaises(w.Fault): a.change_password(sid,'127.0.0.1',current,new)
        new_sid,item=a.change_password(sid,'127.0.0.1','test-only-credential','new-pass')
        self.assertEqual(a.session(new_sid)['csrf'],item['csrf'])
        for old in (sid,second):
            with self.assertRaises(w.Fault): a.session(old)
        self.assertTrue(w.password_ok(a.record(),'new-pass'))
        with self.assertRaises(w.Fault): a.login('127.0.0.1','test-only-credential')
        a.login('127.0.0.1','new-pass')
        nets=w.management_plan_networks(['192.168.1.0/24','10.100.0.0/24'],'192.168.1.26')
        self.assertEqual(nets,['192.168.1.0/24','10.100.0.0/24'])
        r=w.management_access_rsc(nets)
        self.assertLess(r.index('XGW-PANEL WAN drop'),r.index('/ip firewall address-list add'))
        self.assertIn('get $inbound in-interface-list]] != $notWan',r)
        self.assertNotIn('/ip firewall filter set $inbound',r)
        self.assertIn('/container envs set $env value="192.168.1.0/24,10.100.0.0/24"',r)
        for bad in (['0.0.0.0/0'],['192.168.1.2/24'],['10.100.0.0/24'],['192.168.1.0/24','8.8.8.0/24']):
            with self.assertRaises(w.Fault): w.management_plan_networks(bad,'192.168.1.26')
    def test_login_rate_limit(self):
        w.atomic(self.state/'auth.json',w.password_record('test-only-credential'))
        a=w.Auth(self.state)
        for _ in range(5):
            with self.assertRaises(w.Fault) as ctx:a.login('127.0.0.1','bad')
            self.assertEqual(ctx.exception.status,401)
        with self.assertRaises(w.Fault) as ctx:a.login('127.0.0.1','bad')
        self.assertEqual(ctx.exception.status,429)
    def test_sources_not_exposed_and_draft_unchanged_active(self):
        url='https://example.test/SECRET_TOKEN'
        self.store.save_sources(url)
        self.store.save_sources('https://example.test/OTHER',mode='append')
        self.store.save_sources(mode='remove',index=2)
        result=self.store.current()
        self.assertNotIn(url,json.dumps(result));self.assertNotIn('PRIVATE',json.dumps(result))
        active=self.config.read_bytes()
        p={'rules':[{'ip':['geoip:ru'],'out':'direct','comment':'Россия','enabled':False}]}
        self.store.save_policy(p)
        self.assertEqual(self.config.read_bytes(),active)
        self.assertEqual(self.store.policy(),editable_policy(p))
        self.assertEqual(make_plan(p)['direct_networks'],[])
        self.assertNotIn('geoip:ru',str(list(ordered_rules(p))))
        with self.assertRaises(w.Fault):self.store.save_sources('http://example.test/')
    def test_protocol_policy_seed_and_existing_policy(self):
        self.assertEqual(self.store.policy()['rules'][0]['protocol'],['bittorrent'])
        active=self.config.read_bytes()
        original={'rules':[], 'default':'proxy'}
        self.store.save_policy(original)
        self.assertEqual(self.store.policy(),editable_policy(original))
        protocol={'protocol':['bittorrent'],'out':'block','enabled':True}
        self.store.save_policy({**original,'rules':[protocol]})
        self.assertEqual(self.store.policy()['rules'],[protocol])
        self.assertEqual(self.config.read_bytes(),active)

    def test_local_draft_edit_persists_removal_and_empty(self):
        active=self.config.read_bytes()
        self.assertIn('192.168.0.0/16',self.store.current()['policy']['local_bypass'])
        p=self.store.policy()
        p['local_bypass']=['192.168.88.0/24']
        self.store.save_policy(p)
        self.assertEqual(self.store.current()['policy']['local_bypass'],['192.168.88.0/24'])
        self.assertEqual(self.config.read_bytes(),active)
        p['local_bypass']=[]
        self.store.save_policy(p)
        self.assertEqual(self.store.current()['policy']['local_bypass'],[])
        self.assertEqual(make_plan(self.store.policy())['local_networks'],[])
        self.assertEqual(self.config.read_bytes(),active)

    def test_named_subscription_refresh_and_masking(self):
        url='https://sub.example.test/private-token'
        self.store.save_sources(url,mode='append',name='Офис')
        item=self.store.current()['sources'][0]
        self.assertEqual(item['name'],'Офис')
        self.assertEqual(item['host'],'sub.example.test')
        self.assertNotIn(url,json.dumps(item))
        self.assertEqual(self.store.reveal_source(1,item['id'])['url'],url)
        sample=('vless://00000000-0000-4000-8000-000000000001@node.example.test:443?security=tls#Paris\n'
                'hy2://password@node.example.test:443?sni=node.example.test#Office\n'
                'vmess://unsupported-payload#Other\n'
                'hy2://password@node.example.test?insecure=1#Unsafe').encode()
        with patch.object(w,'download_subscription',return_value=sample):
            result=self.store.inspect_source(url)
        row=self.store.current()['sources'][0]
        self.assertEqual(row['count'],4)
        self.assertEqual([x['eligible'] for x in row['nodes']],[True,True,False,False])
        self.assertEqual(row['nodes'][1]['name'],'Office')
        self.assertNotIn('private-token',json.dumps(row))
        self.assertNotIn('hy2://password',json.dumps(row))
        self.assertEqual(len(result),4)
        with patch.object(w,'download_subscription',side_effect=w.SubscriptionError('download failed')):
            with self.assertRaises(w.Fault):self.store.inspect_source(url)
        self.assertEqual(self.store.current()['sources'][0]['count'],4)
        self.assertEqual(self.store.current()['sources'][0]['error'],'download failed')
        self.store.save_sources('https://new.example.test/sub',mode='edit',index=1,expected=item['id'],name='New')
        self.assertIsNone(self.store.current()['sources'][0]['count'])

    def test_subscription_filters_and_manual_choices_survive_refresh(self):
        a='https://sub.example.test/private-token'
        b='https://other.example.test/other-token'
        self.store.save_sources(a+'\n'+b)
        def node(name,host='node.example.test'):
            return 'hy2://synthetic@'+host+':443?security=tls#'+quote(name)
        initial=[node('Автовыбор 🇩🇪'),node('🏳 Германия'),node('Paris'),node('London')]
        with patch.object(w,'download_subscription',return_value='\n'.join(initial).encode()):
            self.store.inspect_source(a);self.store.inspect_source(b)
        s=self.store.current()['sources'][0]
        old_config=self.config.read_bytes()
        old_hash=self.store.source_content_hash(self.store.sources())
        london=s['nodes'][3]['id']
        self.store.save_source_selection(1,s['id'],s['content_sha256'],['аВТОВЫБОР','🏳️'],[london])
        after=self.store.current()['sources']
        self.assertEqual([n['eligible'] for n in after[0]['nodes']],[False,False,True,False])
        self.assertTrue(all(n['eligible'] for n in after[1]['nodes']))
        self.assertEqual(after[0]['selected_count'],1)
        self.assertTrue(after[0]['nodes'][0]['manual_enabled'])
        self.assertIn('Исключён фильтром',after[0]['nodes'][0]['reason'])
        self.assertNotEqual(self.store.source_content_hash(self.store.sources()),old_hash)
        # Reordering, changed URI for a uniquely named node, and new nodes.
        fresh=[node('London','changed.example.test'),node('🏳️ Новый'),node('Rome'),node('Paris')]
        with patch.object(w,'download_subscription',side_effect=lambda u: '\n'.join(fresh if u==a else initial).encode()):
            self.store.request_source_refresh()
            until=time.monotonic()+3
            while self.store.job['state']=='building' and time.monotonic()<until:time.sleep(.01)
            self.assertEqual(self.store.job['state'],'ready',self.store.job)
        # Reload the state from disk as a new web process would.
        self.store=w.Store(self.state,self.geo,self.config,ROOT)
        s2=self.store.current()['sources'][0]
        self.assertEqual([n['eligible'] for n in s2['nodes']],[False,False,True,True])
        self.assertEqual(s2['nodes'][0]['id'],london)
        self.assertEqual(s2['nodes'][0]['manual_enabled'],False)
        self.assertEqual(s2['nodes'][1]['filter_match'],'🏳️')
        with self.assertRaises(w.Fault):
            self.store.save_source_selection(1,s['id'],s['content_sha256'],[],[])
        self.store.save_source_selection(1,s2['id'],s2['content_sha256'],[],[london])
        self.assertEqual([n['eligible'] for n in self.store.current()['sources'][0]['nodes']],[False,True,True,True])
        self.store.save_source_selection(1,s2['id'],s2['content_sha256'],[],[])
        self.assertTrue(all(n['eligible'] for n in self.store.current()['sources'][0]['nodes']))
        self.assertEqual(self.config.read_bytes(),old_config)

    def test_subscription_filters_apply_to_candidate_not_active(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        nodes=['hy2://synthetic@node'+str(i)+'.example.test:443?security=tls#'+quote(name)
               for i,name in enumerate(['Автовыбор','Paris','London','🏳️'])]
        with patch.object(w,'download_subscription',return_value='\n'.join(nodes).encode()):
            self.store.inspect_source(url)
            s=self.store.current()['sources'][0]
            self.store.save_source_selection(1,s['id'],s['content_sha256'],['Автовыбор','🏳️'],[s['nodes'][2]['id']])
            w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
            exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
            before=self.config.read_bytes()
            with patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
                self.store.build(self.store.policy(),self.store.sources(),None)
        self.assertEqual(self.store.job['state'],'ready',self.store.job)
        item=self.store.saved()
        self.assertEqual(item['excluded_nodes'],3)
        self.assertEqual([n['name'] for n in item['node_inventory']],['Paris'])
        self.assertTrue(self.store.current()['draft_matches_latest'])
        self.assertEqual(self.config.read_bytes(),before)
        s=self.store.current()['sources'][0]
        self.store.save_source_selection(1,s['id'],s['content_sha256'],[],[])
        self.assertFalse(self.store.current()['draft_matches_latest'])

    def test_offline_build_uses_last_good_snapshots_and_filters(self):
        a='https://sub.example.test/private-a'; b='https://sub.example.test/private-b'
        self.store.save_sources(a+'\n'+b)
        one='hy2://synthetic@one.example.test#One'; two='hy2://synthetic@two.example.test#Two'
        three='hy2://synthetic@three.example.test#Three'; blocked='hy2://synthetic@bad.example.test#Blocked'
        with patch.object(w,'download_subscription',side_effect=[one.encode(),(two+'\n'+blocked).encode()]):
            self.store.inspect_source(a);self.store.inspect_source(b)
        row=self.store.current()['sources'][1]
        self.store.save_source_selection(2,row['id'],row['content_sha256'],[],[row['nodes'][1]['id']])
        with patch.object(w,'download_subscription',side_effect=[three.encode(),w.SubscriptionError('subscription HTTP status 502')]):
            self.store.request_source_refresh()
            deadline=time.monotonic()+3
            while self.store.job['state']=='building' and time.monotonic()<deadline:time.sleep(.01)
        self.assertEqual(self.store.job['failed_sources'],[2]);self.assertEqual(self.store.job['state'],'ready')
        self.assertEqual(self.store.current()['sources'][1]['error'],'subscription HTTP status 502')
        self.assertEqual(self.store.current()['sources'][1]['count'],2)
        self.assertTrue(self.store.current()['sources'][1]['cached'])
        self.store=w.Store(self.state,self.geo,self.config,ROOT)
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        with patch.object(w,'download_subscription',side_effect=AssertionError('build must not fetch')) as fetch, patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            self.store.build(self.store.policy(),self.store.sources(),None)
            fetch.assert_not_called()
        self.assertEqual(self.store.job['state'],'ready',self.store.job)
        item=self.store.saved()
        self.assertEqual([n['name'] for n in item['node_inventory']],['Three','Two'])
        self.assertEqual(item['source_warnings'],[{'index':2,'state':'cached'}])
        self.assertNotIn('hy2://synthetic',json.dumps(self.store.current()))
        for path in self.store.cache.glob('*.json'):self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(len(list(self.store.cache.glob('*.json'))),2)
        retry=time.time()+301
        self.assertEqual(self.store.due_sources(retry),[b])

    def test_first_run_missing_source_explicit_build_warns_and_auto_waits(self):
        a='https://sub.example.test/a'; b='https://sub.example.test/b'
        self.store.managed=True; self.store.save_sources(a+'\n'+b)
        with patch.object(w,'download_subscription',side_effect=[b'hy2://synthetic@one.example.test#One',w.SubscriptionError('subscription HTTP status 502')]),patch.object(self.store,'request_build') as build:
            self.store.request_source_refresh(automatic=True)
            deadline=time.monotonic()+3
            while self.store.job['state']=='building' and time.monotonic()<deadline:time.sleep(.01)
            build.assert_not_called()
        self.assertFalse(self.store.current()['sources'][1]['cached'])
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        with patch.object(w,'download_subscription',side_effect=AssertionError('no network')),patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}),patch.object(self.store,'apply_latest') as apply:
            self.store.build(self.store.policy(),self.store.sources(),None,True)
            apply.assert_not_called()
        self.assertEqual(self.store.saved()['source_warnings'],[{'index':2,'state':'missing'}])
        self.assertEqual(self.store.saved()['nodes'],1)

    def test_auto_refresh_changed_cache_only(self):
        url='https://sub.example.test/list';self.store.save_sources(url);self.store.managed=True
        first=b'hy2://synthetic@one.example.test#One';second=b'hy2://synthetic@two.example.test#Two'
        with patch.object(w,'download_subscription',return_value=first):self.store.inspect_source(url)
        def force_due():
            meta=self.store.source_meta();meta[w.source_id(url)]['checked_epoch']=1
            w.atomic(self.state/'source-meta.json',meta)
        for payload,expected in [(first,False),(second,True)]:
            force_due()
            with patch.object(w,'download_subscription',return_value=payload),patch.object(self.store,'request_build') as build:
                self.store.request_source_refresh(automatic=True)
                deadline=time.monotonic()+3
                while self.store.job['state']=='building' and time.monotonic()<deadline:time.sleep(.01)
                self.assertEqual(build.called,expected)

    def test_subscription_manual_choice_missing_then_returns(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        one='hy2://synthetic@one.example.test#One'
        two='hy2://synthetic@two.example.test#Two'
        with patch.object(w,'download_subscription',return_value=(one+'\n'+two).encode()):
            self.store.inspect_source(url)
        s=self.store.current()['sources'][0]
        self.store.save_source_selection(1,s['id'],s['content_sha256'],[],[s['nodes'][0]['id']])
        with patch.object(w,'download_subscription',return_value=two.encode()):
            self.store.inspect_source(url)
        s=self.store.current()['sources'][0]
        self.store.save_source_selection(1,s['id'],s['content_sha256'],['irrelevant'],[])
        with patch.object(w,'download_subscription',return_value=(one+'\n'+two).encode()):
            self.store.inspect_source(url)
        self.assertEqual([n['eligible'] for n in self.store.current()['sources'][0]['nodes']],[False,True])

    def test_subscription_selection_validation_and_duplicate_names(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        one='hy2://synthetic@one.example.test#Same'
        two='hy2://synthetic@two.example.test#Same'
        with patch.object(w,'download_subscription',return_value=(one+'\n'+two).encode()):
            self.store.inspect_source(url)
        s=self.store.current()['sources'][0]
        self.assertNotEqual(s['nodes'][0]['id'],s['nodes'][1]['id'])
        for terms,ids in [(None,[]),([''],[]),(['\ufe0f'],[]),([],['not-an-id']),([],['0'*64])]:
            with self.assertRaises(w.Fault):
                self.store.save_source_selection(1,s['id'],s['content_sha256'],terms,ids)
        self.store.save_source_selection(1,s['id'],s['content_sha256'],[],[s['nodes'][1]['id']])
        self.assertEqual([n['eligible'] for n in self.store.current()['sources'][0]['nodes']],[True,False])
        self.store.save_sources('https://new.example.test/a',mode='edit',index=1,expected=s['id'],name='Renamed')
        self.assertIsNone(self.store.current()['sources'][0]['count'])
        with patch.object(w,'download_subscription',return_value=(one+'\n'+two).encode()):
            self.store.inspect_source('https://new.example.test/a')
        self.assertEqual([n['eligible'] for n in self.store.current()['sources'][0]['nodes']],[True,False])

    def test_unique_node_keeps_choice_when_duplicate_name_appears(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        one='hy2://synthetic@one.example.test#Same'
        two='hy2://synthetic@two.example.test#Same'
        with patch.object(w,'download_subscription',return_value=one.encode()):
            self.store.inspect_source(url)
        s=self.store.current()['sources'][0]
        self.store.save_source_selection(1,s['id'],s['content_sha256'],[],[s['nodes'][0]['id']])
        with patch.object(w,'download_subscription',return_value=(two+'\n'+one).encode()):
            self.store.inspect_source(url)
        self.assertEqual([n['eligible'] for n in self.store.current()['sources'][0]['nodes']],[True,False])
        with patch.object(w,'download_subscription',return_value=one.encode()):
            self.store.inspect_source(url)
        self.assertEqual(self.store.current()['sources'][0]['nodes'][0]['eligible'],False)

    def test_legacy_inventory_can_save_filters_before_refresh(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        entry={'updated':'fixture','content_sha256':'legacy','nodes':[{'name':'Автовыбор','eligible':True,'protocol':'vless','reason':None}]}
        w.atomic(self.state/'source-meta.json',{w.source_id(url):entry})
        s=self.store.current()['sources'][0]
        self.assertFalse(s['selection_ready'])
        self.store.save_source_selection(1,s['id'],s['content_sha256'],['Автовыбор'],[])
        self.assertFalse(self.store.current()['sources'][0]['nodes'][0]['eligible'])
        with patch.object(w,'download_subscription',return_value='hy2://synthetic@one.example.test#Автовыбор'.encode()):
            self.store.inspect_source(url)
        s=self.store.current()['sources'][0]
        self.assertTrue(s['selection_ready'])
        self.assertFalse(s['nodes'][0]['eligible'])

    def test_subscription_schedule_and_snapshot(self):
        self.assertEqual(self.store.source_settings()['interval_seconds'],86400)
        self.store.save_source_settings({'auto_update':False,'interval_seconds':3600})
        self.assertEqual(self.store.source_settings()['auto_update'],False)
        with self.assertRaises(w.Fault):self.store.save_source_settings({'auto_update':True,'interval_seconds':0})
        self.store.record_router_status('XGW-STATUS|false\nXGW-CLIENT|192.168.88.10:1234\nXGW-CLIENT|192.168.88.10\nXGW-CLIENT|192.168.88.26\nXGW-END')
        report=self.store.current()['router_status']
        self.assertTrue(report['gate_enabled'])
        self.assertEqual(report['clients'],['192.168.88.10','192.168.88.26'])
        with self.assertRaises(w.Fault):self.store.record_router_status('XGW-STATUS|false')

    def test_router_report_tolerates_unavailable_conntrack_rows(self):
        report="XGW-STATUS|false\nXGW-CLIENT|192.168.88.55:15555\nXGW-CLIENT|192.168.88.55\nXGW-CLIENT|\nXGW-CLIENT|nil\nXGW-SKIPPED|3\nXGW-TRUNCATED\nXGW-END"
        observed=self.store.parse_router_status(report)
        self.assertTrue(observed["gate_enabled"])
        self.assertEqual(observed["clients"],["192.168.88.55"])
        self.assertEqual(observed["skipped_clients"],5)
        self.assertTrue(observed["truncated"])
        release="release-"+"a"*32
        self.assertEqual(self.store.wizard_report(report+"\nXGW-WIZARD|"+release+"|9|OK\nXGW-WIZARD-END",release,9,True)["skipped_clients"],5)
        with self.assertRaises(w.Fault):
            self.store.parse_router_status("XGW-END\nXGW-STATUS|false")

    def test_upgrade_refreshes_legacy_catalog_and_hysteria(self):
        url='https://sub.example.test/list'
        self.store.save_sources(url)
        key=w.source_id(url)
        now=time.time()
        w.atomic(self.state/'source-meta.json',{key:{
            'updated':'2026-12-24T00:00:00Z','nodes':[{'name':'Автовыбор','eligible':True,'protocol':'vless','reason':None}],
            'exclude_names':['Автовыбор','🏳️'],'manual_disabled':[]}})
        w.atomic(self.state/'source-auto.json',{'last_attempt':now})
        self.assertTrue(self.store.current()['sources'][0]['catalog_stale'])
        self.assertTrue(self.store.source_refresh_due(now))
        self.store.save_source_settings({'auto_update':False,'interval_seconds':86400})
        self.assertFalse(self.store.source_refresh_due(now))
        self.store.save_source_settings({'auto_update':True,'interval_seconds':86400})
        base='hy2://synthetic@node.example.test:443?security=tls&sni=node.example.test&alpn=h3&fp=chrome&obfs=salamander&obfs-password=test#'
        uris=[base+quote(t) for t in ['Автовыбор','RU 🏳️ 1','Finland']]
        with patch.object(w,'download_subscription',return_value='\n'.join(uris).encode()):
            self.store.inspect_source(url)
        source=self.store.current()['sources'][0]
        self.assertFalse(source['catalog_stale'])
        self.assertTrue(source['selection_ready'])
        self.assertEqual([n['compatible'] for n in source['nodes']],[True,True,True])
        self.assertEqual([n['eligible'] for n in source['nodes']],[False,False,True])
        self.assertFalse(self.store.source_refresh_due(now))

    def test_observations_sanitize_and_parse_burst(self):
        payload={'observatory':{
            'node-1':{'alive':True,'delay':185,'health_ping':{'all':3,'fail':1,'average':185000000}},
            'node-2':{'health_ping':{'all':3,'fail':3}},
            'node-3':{'health_ping':{'all':0,'fail':0}},
            'node-4':{'alive':True,'health_ping':{'all':2,'fail':0,'average':42000000}},
            'node-5':{'last_try_time':1798115000,'delay':99999999,'error':'PRIVATE'},
            'unrelated':{'alive':True,'delay':1}}}
        parsed=w.parse_observations(payload,['node-1','node-2','node-3','node-4','node-5'])
        self.assertEqual([parsed['node-'+str(i)]['status'] for i in range(1,6)],['up','down','pending','up','down'])
        self.assertEqual([parsed['node-'+str(i)]['delay_ms'] for i in range(1,6)],[185,None,None,42,None])
        self.assertNotIn('PRIVATE',json.dumps(parsed))
        self.assertNotIn('unrelated',parsed)
        self.assertIsNone(w.parse_observations({'cmdline':['PRIVATE']},['node-1']))

    def test_balancer_info_parser_and_loopback_query(self):
        tags=["node-1","node-2"]
        for key in ("principle_target","principleTarget"):
            payload={"balancer":{key:{"tag":["node-2","","node-2"]},"override":{"target":""}}}
            self.assertEqual(w.parse_balancer(payload,tags),{"tags":["node-2"],"override":None})
        self.assertEqual(w.parse_balancer({"balancer":{}},tags),{"tags":[],"override":None})
        self.assertEqual(w.parse_balancer({"balancer":{"override":{"target":"direct"}}},tags),{"tags":[],"override":"direct"})
        self.assertIsNone(w.parse_balancer({"balancer":{"principleTarget":{"tag":["PRIVATE"]}}},tags))
        self.assertIsNone(w.parse_balancer({"not_balancer":{}},tags))
        with patch.object(w.subprocess,"run") as run:
            run.return_value.stdout=b'{"balancer":{"principleTarget":{"tag":["node-1"]}}}'
            self.assertEqual(w.read_balancer(tags,"tproxy")["tags"],["node-1"])
            self.assertEqual(run.call_args.args[0],["xray","api","bi","--server=127.0.0.1:11112","--timeout=1","--json","pool"])
            self.assertEqual(w.read_balancer(tags,"socks")["tags"],["node-1"])
            self.assertEqual(run.call_args.args[0][-1],"probe-pool")
            run.side_effect=w.subprocess.TimeoutExpired("xray",2)
            self.assertIsNone(w.read_balancer(tags,"socks"))

    def test_active_nodes_use_exact_match_and_metrics(self):
        uri='hy2://synthetic@node.example.test:443?security=tls#'+quote('Финляндия')
        self.store.save_sources(uri,mode='append',name='Офис')
        self.store.inspect_source(uri)
        conf=w.GEN['build_config']([uri],{},'socks')
        self.config.write_text(json.dumps(conf))
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'metrics_enabled':True,'config_sha256':w.hashfile(self.config)})
        with patch.object(w,'read_observations',return_value={'node-1':{'status':'up','delay_ms':42}}), patch.object(w,'read_balancer',return_value={'tags':['node-1'],'override':None}):
            active=self.store.active_nodes()
        node=active['nodes'][0]
        self.assertEqual((node['name'],node['source'],node['address'],node['port']),('Финляндия','Офис','node.example.test',443))
        self.assertEqual(node['observation']['delay_ms'],42)
        self.assertEqual(active['balancer_selection']['tags'],['node-1'])
        self.assertEqual(active['balancer_status'],'available')
        self.assertEqual(conf['api'],{'tag':'xgw-api','listen':'127.0.0.1:11112','services':['RoutingService']})
        self.assertNotIn('synthetic',json.dumps(active))
        self.config.write_text('{}')
        with patch.object(w,'read_observations') as fetch:
            self.assertEqual(self.store.active_nodes()['nodes'],[])
            fetch.assert_not_called()

    def test_lan_device_report_is_read_only_deduplicated(self):
        active=self.config.read_bytes()
        before=self.store.policy()
        report=self.store.record_devices('terminal> command\nXGW-DEVICES-BEGIN\n'
            'XGW-DEVICE|ARP|192.168.88.10|02:AA:BB:CC:DD:EE|\n'
            'XGW-DEVICE|DHCP|192.168.88.10|02:AA:BB:CC:DD:EE|Test client\n'
            'XGW-DEVICE|ARP|192.168.88.26|02:AA:BB:CC:DD:FF|\n'
            'XGW-DEVICE|ARP|192.168.88.34|00:00:00:00:00:00|\nXGW-DEVICES-END')
        self.assertEqual([d['ip'] for d in report['devices']],['192.168.88.10','192.168.88.26'])
        self.assertEqual(report['devices'][0]['name'],'Test client')
        self.assertEqual(report['devices'][0]['source'],'DHCP')
        self.assertEqual(self.store.current()['router_devices'],report)
        cmd=self.store.current()['router_commands']['devices']
        self.assertIn('where interface="bridge"',cmd)
        for word in (' add ', ' remove ', ' enable ', ' disable '): self.assertNotIn(word,cmd)
        with self.assertRaises(w.Fault): self.store.record_devices('XGW-DEVICES-BEGIN')
        self.assertEqual(self.store.current()['router_devices'],report)
        self.assertEqual(self.store.policy(),before)
        self.assertEqual(self.config.read_bytes(),active)

    def test_lan_device_report_static_dynamic_comments(self):
        b64=lambda s:base64.b64encode(s.encode()).decode()
        report=self.store.record_devices("XGW-DEVICES-BEGIN\n"+
            f"XGW-DEVICE|DHCP-S|192.168.88.15|02:AA:BB:CC:DD:EE|{b64('Air-Monitor')}|{b64('Датчик | гостиная')}\n"+
            f"XGW-DEVICE|DHCP-D|192.168.88.16|02:AA:BB:CC:DD:FF|{b64('ESP')}|\n"+
            f"XGW-DEVICE|ARP-V2|192.168.88.17|02:AA:BB:CC:DD:AA||{b64('Свитч')}\n"+"XGW-DEVICES-END")
        devices=report["devices"]
        self.assertEqual([x["assignment"] for x in devices],["static","dynamic","unknown"])
        self.assertEqual(devices[0]["comment"],"Датчик | гостиная")
        self.assertEqual(devices[2]["comment"],"Свитч")
        self.assertIn("get $xgwLease dynamic",self.store.current()["router_commands"]["devices"])
        self.assertIn("get $xgwLease comment",self.store.current()["router_commands"]["devices"])

    def test_lan_device_report_rejoins_winbox_wrapped_base64(self):
        static="XGW-DEVICE|DHCP-S|192.168.88.15|02:AA:BB:CC:DD:EE|"
        host=base64.b64encode("Synthetic monitor".encode()).decode()
        comment=base64.b64encode("Датчик | гостиная".encode()).decode()
        raw=static+host[:10]+"\n"+host[10:]+"|"+comment[:8]+"\n"+comment[8:]
        raw+="\nXGW-DEVICE|DHCP-D|192.168.88.16|02:AA:BB:CC:DD:FF|RVNQ\n|"
        raw+="\nXGW-DEVICE|DHCP-S|192.168.88.17|02:AA:BB:CC:DD:AA||dHVybg=\n="
        raw+="\nXGW-DEVICE|ARP-V2|192.168.88.18|02:AA:BB:CC:DD:BB||U3dpdGNo"
        report=self.store.record_devices("XGW-DEVICES-BEGIN\n"+raw+"\nXGW-DEVICES-END")
        devices=report["devices"]
        self.assertEqual([x["assignment"] for x in devices],["static","dynamic","static","unknown"])
        self.assertEqual(devices[0]["name"],"Synthetic monitor")
        self.assertEqual(devices[0]["comment"],"Датчик | гостиная")
        self.assertEqual(devices[1]["name"],"ESP")
        self.assertEqual(devices[2]["comment"],"turn")
        self.assertEqual(devices[3]["comment"],"Switch")
        with self.assertRaises(w.Fault):
            self.store.record_devices("XGW-DEVICES-BEGIN\n"+raw+"\nnot a continuation!\nXGW-DEVICES-END")
        self.assertEqual(self.store.current()["router_devices"],report)

    def seed_independent(self):
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        w.atomic(self.root/'router-settings.json',target)
        self.store=w.Store(self.state,self.geo,self.config,ROOT,managed=True);self.store.mode='tproxy'
        self.store.save_policy({'service':{'mode':'selected','clients':[{'name':'A','network':'192.168.10.5/32','enabled':True,'profile':None}]},'local_bypass':['10.0.0.0/8'],'rules':[]})
        uri='hy2://synthetic@node.example.test#One';self.store.save_sources(uri);self.store.inspect_source(uri)
        policy=self.store.policy();plan=self.store.router_plan(policy);w.atomic(self.state/'confirmed-plan.json',plan)
        cfg=w.GEN['build_config']([uri],policy,'tproxy');raw=json.dumps(cfg).encode();sha=hashlib.sha256(raw).hexdigest()
        configs=self.geo/'configs';configs.mkdir();(configs/(sha+'.json')).write_bytes(raw)
        ref={'sha256':sha,'release':'release-'+'a'*32,'nodes':[{'tag':'node-1','name':'One','source':'Test'}],
             'router':target,'router_generation':plan['generation'],'policy_sha256':w.digest(policy),'policy_snapshot':policy,
             'sources_sha256':w.digest(self.store.sources()),'source_content_sha256':self.store.source_content_hash(self.store.sources())}
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','config_sha256':sha,'managed_config':ref,'files':{}})
        w.atomic(self.geo/'config-active.json',{'active':ref,'previous':None})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        return policy,plan,ref

    def test_node_apply_ignores_pending_router_and_unrelated_drafts(self):
        active,confirmed,ref=self.seed_independent()
        draft={**active,'local_bypass':['192.168.0.0/16'],'strategy':'leastPing','rules':[{'ip':['geoip:ru'],'out':'direct'}]}
        self.store.save_policy(draft);self.store.save_sources('hy2://synthetic@new.example.test#New')
        with patch.object(self.store,'apply_latest') as apply,patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            self.store.request_build('nodes')
            until=time.monotonic()+3
            while self.store.job['state']=='building' and not apply.called and time.monotonic()<until:time.sleep(.01)
            item=self.store.saved();self.assertIsNotNone(item,self.store.job)
            apply.assert_called_once_with(item)
        self.assertEqual(item['scope'],'nodes');self.assertEqual(item['router_generation'],confirmed['generation'])
        self.assertFalse(any(f.endswith('.rsc') for f in item['files']))
        self.assertEqual(w.read(self.store.releases/item['release']/'policy.snapshot.json'),active)
        self.assertEqual(w.read(self.state/'confirmed-plan.json'),confirmed)
        self.assertFalse(self.store.current()['router_matches_settings'])
        self.assertTrue(self.store.latest_matches_settings(item))

    def test_balance_and_routing_reuse_running_pool_without_subscriptions(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_policy({**active,'strategy':'leastPing','rules':[{'ip':['geoip:ru'],'out':'direct'}]})
        self.store.save_sources('https://unavailable.example.test/token')
        for scope in ('balance','routing'):
            self.store.job={'state':'ready'}
            with patch.object(self.store,'apply_latest') as apply, patch.object(w,'download_subscription',side_effect=AssertionError('no download')),patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
                self.store.request_build(scope)
                until=time.monotonic()+3
                while self.store.job['state']=='building' and not apply.called and time.monotonic()<until:time.sleep(.01)
                item=self.store.saved();apply.assert_called_once_with(item)
            snapshot=w.read(self.store.releases/item['release']/'policy.snapshot.json')
            self.assertEqual(item['sources_sha256'],ref['sources_sha256'])
            self.assertEqual([x['name'] for x in item['node_inventory']],['One'])
            self.assertEqual(snapshot.get('strategy'),'leastPing' if scope=='balance' else None)
            self.assertEqual(len(snapshot['rules']),0 if scope=='balance' else 1)

    def test_policy_operation_keeps_its_own_result_after_background_refresh(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_policy({**active,'rules':[{'ip':['geoip:ru'],'out':'direct'}]})
        with patch.object(threading.Thread,'start'):
            op=self.store.request_build('routing')
        self.assertEqual(self.store.current()['operations'][op]['state'],'building')
        self.assertEqual(self.store.current()['operations'][op]['scope'],'routing')
        self.store.set_job({'state':'building','message':'Переключение Xray','release':'release-'+'b'*32},op)
        self.store.set_job({'state':'ready','applied':True,'message':'Конфигурация применена.'},op)
        self.store.job={'state':'building','kind':'sources','message':'Загрузка подписок'}
        result=self.store.current()['operations'][op]
        self.assertEqual(result['scope'],'routing')
        self.assertTrue(result['applied'])
        self.assertEqual(result['state'],'ready')
        self.assertEqual(self.store.current()['job']['kind'],'sources')

    def test_router_only_no_source_or_xray_build_and_transaction_lock(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_sources('https://unavailable.example.test/token')
        self.store.save_policy({**active,'service':{'mode':'all','clients':[]}})
        with patch.object(w,'download_subscription',side_effect=AssertionError('no network')),patch.object(self.store,'build') as build:
            item=self.store.stage_router();self.assertTrue(item['router_changes']);self.assertFalse(self.store.router_needs_xray(item))
            self.store.begin_router(item['release'])
            with self.assertRaises(w.Fault):self.store.request_build('nodes')
            with self.assertRaises(w.Fault):self.store.confirm_router(item['release'],True)
            self.store.router_prepared(item['release']);self.assertEqual(self.store.router_tx()['phase'],'ready')
            self.store.confirm_router(item['release'],True);build.assert_not_called()
        self.assertIsNone(self.store.router_tx());self.assertEqual(w.read(self.state/'confirmed-plan.json')['generation'],item['generation'])
        self.assertEqual(w.read(self.geo/'status.json')['config_sha256'],ref['sha256'])
        self.assertTrue(self.store.current()['router_matches_settings'])
        # The old Xray snapshot is still compatible with the new LAN scope.
        self.assertEqual(self.store.pin_confirmed(self.store.active_policy(),w.read(self.state/'confirmed-plan.json'))['service']['mode'],'all')

    def test_wizard_full_transaction_reports_and_resume(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_policy({**active,'service':{'mode':'all','clients':[]}})
        item=self.store.stage_router();name=item['release']
        self.store.begin_router(name)
        def report(step,disabled,release=name,extra=""):
            return f"XGW-STATUS|{str(disabled).lower()}\nXGW-END\nXGW-WIZARD|{release}|{step}|OK\n{extra}XGW-WIZARD-END"
        disable=self.store.download(name,'wizard-disable.rsc').decode()
        policy=self.store.download(name,'wizard-policy.rsc').decode()
        self.assertIn(f'XGW-WIZARD|{name}|5|OK',disable)
        self.assertIn(f'XGW-WIZARD|{name}|6|OK',policy)
        self.assertNotIn('/ip firewall mangle enable $xgwGate',policy)
        self.assertIn('in-interface="office-lan"',policy)
        with self.assertRaises(w.Fault):self.store.download(name,'wizard-enable.rsc')
        for bad in (report(5,True),report(6,False),report(6,True,'release-'+'b'*32),report(6,True,extra='XGW-WIZARD-ERROR|failed\n')):
            with self.assertRaises(w.Fault):self.store.router_prepared(name,bad)
        self.assertEqual(self.store.router_tx()['phase'],'started')
        with patch.object(self.store,'build') as build:
            self.store.router_prepared(name,report(6,True))
            build.assert_not_called()
        self.assertEqual(self.store.router_tx()['phase'],'ready')
        enable=self.store.download(name,'wizard-enable.rsc').decode()
        status=self.store.download(name,'wizard-status.rsc').decode()
        self.assertIn('/ip firewall mangle enable $xgwGate',enable)
        self.assertIn('unexpected gate state',status)
        self.assertNotIn('/ip firewall mangle enable $xgwGate',status)
        with self.assertRaises(w.Fault):self.store.confirm_router(name,True,report(9,True))
        self.assertIsNotNone(self.store.router_tx())
        self.store.confirm_router(name,True,report(9,False).replace('XGW-END','XGW-CLIENT|192.168.10.5:12345\nXGW-END'))
        self.assertIsNone(self.store.router_tx())
        self.assertEqual(self.store.current()['confirmed'],item['generation'])
        self.assertTrue(self.store.current()['router_status']['gate_enabled'])
        self.assertEqual(self.store.current()['router_status']['clients'],['192.168.10.5'])

    def test_wizard_off_mode_and_recovery(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_policy({**active,'service':{'mode':'off','clients':[]}})
        item=self.store.stage_router();name=item['release'];self.store.begin_router(name)
        report=lambda step:f"XGW-STATUS|true\nXGW-END\nXGW-WIZARD|{name}|{step}|OK\nXGW-WIZARD-END"
        self.store.router_prepared(name,report(6))
        code=self.store.download(name,'wizard-enable.rsc').decode()
        self.assertNotIn('/ip firewall mangle enable $xgwGate',code)
        self.assertIn(f'XGW-WIZARD|{name}|8|OK',code)
        self.assertIn('/ip firewall mangle disable $xgwGate',self.store.download(name,'wizard-abort.rsc').decode())
        self.store.confirm_router(name,True,report(9))
        self.assertFalse(self.store.current()['router_status']['gate_enabled'])

    def test_linked_router_uses_active_pool_and_requires_core_confirmation(self):
        active,confirmed,ref=self.seed_independent()
        self.store.save_sources('https://unavailable.example.test/token')
        self.store.save_policy({**active,'local_bypass':['172.16.0.0/12'],'strategy':'leastPing'})
        item=self.store.stage_router();self.assertTrue(self.store.router_needs_xray(item));self.store.begin_router(item['release'])
        with patch.object(self.store,'apply_latest') as apply,patch.object(w,'download_subscription',side_effect=AssertionError('no network')),patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            self.store.router_prepared(item['release'])
            until=time.monotonic()+3
            while self.store.job['state']=='building' and not apply.called and time.monotonic()<until:time.sleep(.01)
            latest=self.store.saved();apply.assert_called_once_with(latest,True)
        self.assertEqual(latest['router_release'],item['release']);self.assertEqual(latest['sources_sha256'],ref['sources_sha256'])
        snapshot=w.read(self.store.releases/latest['release']/'policy.snapshot.json');self.assertEqual(snapshot['local_bypass'],['172.16.0.0/12']);self.assertNotIn('strategy',snapshot)
        self.assertEqual(self.store.router_tx()['phase'],'prepared')
        with self.assertRaises(w.Fault):self.store.confirm_router(item['release'],True)

    def test_managed_build_auto_apply_and_tproxy_guard(self):
        self.store.managed=True
        self.store.save_sources('hy2://synthetic@node.example.test#One')
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        with patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            self.store.mode="socks"
            with patch.object(self.store,"apply_latest") as apply:
                self.store.build(self.store.policy(),self.store.sources(),None,True)
                apply.assert_called_once()
                self.assertEqual(apply.call_args.args[0]["node_inventory"][0]["name"],"One")
            self.store.mode="tproxy"
            with patch.object(self.store,"apply_latest") as apply:
                self.store.build(self.store.policy(),self.store.sources(),None,True)
                apply.assert_not_called()
            self.assertTrue(self.store.job["router_pending"])

    def test_web_waits_for_supervisor_commit(self):
        self.store.mode="socks"
        old_sha="a"*64;new_sha="b"*64
        w.atomic(self.geo/"status.json",{"state":"running","core_ready":True,"config_sha256":old_sha})
        item={"release":"release-"+"c"*32,"socks_config_sha256":new_sha}
        request_path=self.geo/"config-apply.request.json"
        def supervisor():
            deadline=time.monotonic()+3
            while not request_path.exists() and time.monotonic()<deadline: time.sleep(.01)
            req=json.loads(request_path.read_text())
            request_path.unlink()
            w.atomic(self.geo/"status.json",{"state":"running","core_ready":True,
                "config_sha256":new_sha,"config_operation":{"id":req["id"],"result":"applied"}})
        thread=threading.Thread(target=supervisor,daemon=True);thread.start()
        self.store.apply_latest(item)
        thread.join(timeout=3)
        self.assertEqual(self.store.job["state"],"ready")
        self.assertIn("применена",self.store.job["message"])

    def test_managed_status_uses_committed_inventory_not_latest(self):
        uri='hy2://synthetic@node.example.test#Original'
        self.store.save_sources(uri)
        self.store.inspect_source(uri)
        cfg=w.GEN["build_config"]([uri],{},"socks")
        raw=json.dumps(cfg).encode();sha=hashlib.sha256(raw).hexdigest()
        configs=self.geo/"configs";configs.mkdir()
        (configs/(sha+".json")).write_bytes(raw)
        ref={"sha256":sha,"release":"release-"+"a"*32,"nodes":[{"tag":"node-1","name":"Original","source":"Office"}],
             "policy_sha256":w.digest(self.store.policy()),"sources_sha256":w.digest(self.store.sources()),
             "source_content_sha256":self.store.source_content_hash(self.store.sources())}
        w.atomic(self.geo/"status.json",{"state":"running","core_ready":True,"active":"builtin","config_sha256":sha,"managed_config":ref})
        self.assertTrue(self.store.current()["active_matches_settings"])
        self.store.save_sources("hy2://synthetic@other.example.test#Other")
        self.assertFalse(self.store.current()["active_matches_settings"])
        self.assertEqual(self.store.active_nodes()["nodes"][0]["name"],"Original")

    def test_selected_clients_and_off_do_not_modify_live(self):
        active=self.config.read_bytes()
        p=self.store.policy()
        p['service']['mode']='all'
        p['service']['clients']=[{'name':'Test client','network':'192.168.88.10/32','enabled':False,'profile':None}]
        self.store.save_policy(p)
        plan=make_plan(self.store.policy())
        self.assertEqual(plan['scope']['excluded'],['192.168.88.10/32'])
        self.assertIsNone(self.store.current()['router_status'])
        self.assertEqual(self.config.read_bytes(),active)
        p['service']['mode']='off';self.store.save_policy(p)
        self.assertEqual(make_plan(self.store.policy())['scope']['mode'],'off')

    def test_metadata_does_not_change_direct_offload(self):
        policy={'rules':[{'ip':['198.51.100.0/24'],'out':'direct','enabled':True,'comment':'Test'}]}
        self.assertEqual(make_plan(policy)['direct_networks'],['198.51.100.0/24'])
        self.assertNotIn('comment',list(ordered_rules(policy))[1])
    def test_geo_settings_validation_and_refresh(self):
        good=json.loads((ROOT/'geo-settings.example.json').read_text());good['interval_seconds']=3600
        self.store.save_settings(good)
        self.assertEqual(w.settings_view(self.state)['interval_seconds'],3600)
        good['geoip']['url']='http://example.test/a'
        with self.assertRaises(w.Fault):self.store.save_settings(good)
        self.store.refresh()
        self.assertTrue((self.geo/'refresh.request').exists())
    def test_build_real_compiler_with_stub_xray(self):
        self.store.save_sources('vless://00000000-0000-4000-8000-000000000001@example.test:443?security=tls&type=tcp&encryption=none')
        self.store.save_policy({'rules':[{'ip':['192.0.2.8'],'out':'direct'},{'ip':['geoip:ru'],'out':'direct'}]})
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        with patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            self.store.build(self.store.policy(),self.store.sources(),None)
        self.assertEqual(self.store.job['state'],'ready',self.store.job)
        item=self.store.saved()
        self.assertTrue(item['router_changes']);self.assertEqual(item['direct_networks'],[])
        self.assertNotIn('router-enable.rsc',item['files'])
        self.assertEqual(item['node_inventory'][0]['tag'],'node-1')
        self.assertEqual(item['service']['mode'],'off')
        raw=self.store.download(item['release'],'config-tproxy.json')
        self.assertEqual(hashlib.sha256(raw).hexdigest(),item['config_sha256'])
        socks=self.store.download(item['release'],'config-socks.json')
        self.assertEqual(hashlib.sha256(socks).hexdigest(),item['socks_config_sha256'])
        self.assertEqual([n['tag'] for n in json.loads(socks)['inbounds']],['probe-socks'])
        self.assertEqual(json.loads(socks)['metrics']['listen'],'127.0.0.1:11111')
        with self.assertRaises(w.Fault):self.store.download(item['release'],'../../auth.json')
        with self.assertRaises(w.Fault):self.store.confirm(item['release'],True)
        self.config.write_bytes(raw)
        with self.assertRaises(w.Fault):self.store.confirm(item['release'],True)
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','config_sha256':item['config_sha256']})
        self.store.confirm(item['release'],True)
        self.assertEqual(w.read(self.state/'confirmed-plan.json')['generation'],item['router_generation'])
    def test_configured_target_compiler_handoff(self):
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        w.atomic(self.root/'router-settings.json',target)
        store=w.Store(self.state,self.geo,self.config,ROOT,managed=True)
        store.save_sources('hy2://synthetic@node.example.test#One')
        w.atomic(self.geo/'status.json',{'state':'running','core_ready':True,'active':'builtin','files':{}})
        exe=self.root/'xray';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o700)
        store.mode='tproxy'
        with patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ['PATH']}):
            store.build(store.policy(),store.sources(),None,True)
        item=store.saved()
        self.assertEqual(item['router'],target)
        self.assertEqual(item['service']['mode'],'off')
        self.assertNotIn('router-enable.rsc',item['files'])
        self.assertTrue(store.job['router_pending'])
        self.assertIn(b'office-lan',store.download(item['release'],'router-prepare.rsc'))
        self.assertTrue(store.latest_matches_settings(item))
        store.router={**target,'container_name':'different'}
        self.assertFalse(store.latest_matches_settings(item))

    def test_invalid_candidate_not_published(self):
        self.store.save_sources('vless://broken')
        self.store.build(self.store.policy(),self.store.sources(),None)
        self.assertEqual(self.store.job['state'],'failed')
        self.assertIsNone(self.store.saved())
    def test_install_password_is_random_local_and_not_reset(self):
        self.assertFalse(w.provision_install_password(self.state))
        self.assertTrue(w.provision_install_password(self.state,True))
        handoff=self.state/'install-password.txt'
        secret=handoff.read_text()
        self.assertGreaterEqual(len(secret),32)
        self.assertEqual(handoff.stat().st_mode & 0o777,0o600)
        record=(self.state/'auth.json').read_bytes()
        self.assertNotIn(secret.encode(),record)
        self.assertFalse(w.provision_install_password(self.state,True))
        w.Auth(self.state).login('127.0.0.1',secret)
        self.assertFalse(handoff.exists())
        self.assertEqual((self.state/'auth.json').read_bytes(),record)

    def test_tls_api_origin_csrf_and_auth(self):
        w.atomic(self.state/'auth.json',w.password_record('test-only-credential'))
        cert,key=w.prepare_cert(self.state,'127.0.0.1')
        server=w.Server(('127.0.0.1',0),self.store,[ipaddress.ip_network('127.0.0.1/32')])
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        get=server.get_request
        def tls_get():
            s,a=get();return ctx.wrap_socket(s,server_side=True,do_handshake_on_connect=False),a
        server.get_request=tls_get
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        port=server.server_port;origin=f'https://127.0.0.1:{port}'
        client_ctx=ssl.create_default_context(cafile=str(cert))
        def req(method,path,data=None,headers=None):
            h=http.client.HTTPSConnection('127.0.0.1',port,context=client_ctx,timeout=5)
            if data is not None:
                headers={'Content-Type':'application/json',**(headers or {})};data=json.dumps(data)
            h.request(method,path,data,headers or {})
            r=h.getresponse();body=r.read();result=(r.status,body,dict(r.getheaders()))
            h.close();return result
        self.assertEqual(req('GET','/api/state')[0],401)
        code,body,_=req('GET','/')
        self.assertEqual(code,200)
        self.assertIn(b'href="/favicon.svg"',body)
        self.assertIn(b'src="/logo.svg"',body)
        self.assertIn(b'class="masthead"',body)
        self.assertEqual(body.count(b'src="/logo.svg"'),2)
        for asset in ('logo.svg','logo-dark.svg','favicon.svg'):
            code,body,headers=req('GET','/'+asset)
            self.assertEqual(code,200)
            self.assertEqual(headers['Content-Type'],'image/svg+xml')
            self.assertEqual(body,(ROOT/'web'/asset).read_bytes())
            self.assertEqual(headers['X-Content-Type-Options'],'nosniff')
        self.assertEqual(req('POST','/api/login',{'password':'test-only-credential'})[0],403)
        hs={'Origin':origin,'X-XGW-Request':'1'}
        code,raw,headers=req('POST','/api/login',{'password':'test-only-credential'},hs)
        self.assertEqual(code,200,raw)
        csrf=json.loads(raw)['csrf'];cookie=headers['Set-Cookie'].split(';')[0]
        self.assertIn('Secure',headers['Set-Cookie']);self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertEqual(req('GET','/api/state',headers={'Cookie':cookie})[0],200)
        self.assertEqual(req('POST','/api/sources',{'sources':'https://example.test/a'},{**hs,'Cookie':cookie})[0],403)
        h={**hs,'Cookie':cookie,'X-CSRF-Token':csrf}
        geo_request={'kind':'geosite','action':'categories'}
        self.assertEqual(req('POST','/api/geo/browse',geo_request,hs)[0],401)
        self.assertEqual(req('POST','/api/geo/browse',geo_request,{**hs,'Cookie':cookie})[0],403)
        with patch.object(self.store,'browse_geo',return_value={'items':[],'total':0}):
            code,raw,_=req('POST','/api/geo/browse',geo_request,h)
            self.assertEqual(code,200)
            self.assertEqual(json.loads(raw),{'items':[],'total':0})
        self.assertEqual(req('POST','/api/sources',{'sources':'https://example.test/a'},h)[0],200)
        source=self.store.current()['sources'][0]
        selection={'index':1,'id':source['id'],'content_sha256':None,'exclude_names':['Автовыбор'],'manual_disabled':[]}
        self.assertEqual(req('POST','/api/sources/selection',selection,{**hs,'Cookie':cookie})[0],403)
        self.assertEqual(req('POST','/api/sources/selection',selection,h)[0],200)
        self.assertEqual(self.store.current()['sources'][0]['exclude_names'],['Автовыбор'])
        change={'current':'test-only-credential','new':'new-pass'}
        self.assertEqual(req('POST','/api/password',change,hs)[0],401)
        self.assertEqual(req('POST','/api/password',change,{**hs,'Cookie':cookie})[0],403)
        self.assertEqual(req('GET','/api/access',headers={'Cookie':cookie})[0],200)
        code,raw,headers=req('POST','/api/password',change,h)
        self.assertEqual(code,200,raw)
        self.assertEqual(req('GET','/api/state',headers={'Cookie':cookie})[0],401)
        cookie=headers['Set-Cookie'].split(';')[0]
        h={**hs,'Cookie':cookie,'X-CSRF-Token':json.loads(raw)['csrf']}
        self.assertEqual(req('POST','/api/logout',{},h)[0],200)
        self.assertEqual(req('GET','/api/state',headers={'Cookie':cookie})[0],401)
if __name__=='__main__':unittest.main()
