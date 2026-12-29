import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).parent.parent))
from policy_model import LOCAL_DEFAULTS, editable_policy, local_networks, ordered_rules, PolicyError, validate_policy
from router_policy import make_plan, scripts, empty_plan, validate_plan, apply_rsc


class CompilerTests(unittest.TestCase):
    def test_legacy_local_defaults_and_additions(self):
        n=local_networks({'local_networks':['198.51.100.0/24']})
        for ip in ['192.168.89.2','10.200.0.1','172.31.255.2','100.64.1.1','198.51.100.7','fc00::1']:
            self.assertTrue(any(ipaddress.ip_address(ip) in ipaddress.ip_network(net) for net in n))
        with self.assertRaises(PolicyError):
            local_networks({'local_networks':['0.0.0.0/0']})

    def test_editable_local_replacement(self):
        p={'local_bypass':['192.168.88.0/24','172.31.255.0/30'],
           'rules':[{'ip':['192.168.89.0/24'],'out':'proxy'}]}
        r=list(ordered_rules(p))
        self.assertEqual(r[0],{'ip':['172.31.255.0/30','192.168.88.0/24'],'out':'direct'})
        self.assertEqual(r[1],p['rules'][0])
        plan=make_plan(p)
        self.assertEqual(plan['schema'],3)
        self.assertEqual(plan['local_networks'],r[0]['ip'])
        self.assertNotIn('192.168.0.0/16',apply_rsc(plan))
        self.assertIn('disable $xgwLegacy',apply_rsc(plan))
        for ip in ['192.168.89.2','10.200.0.1']:
            self.assertFalse(any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in plan['local_networks']))

    def test_empty_local_replacement(self):
        p={'local_bypass':[],'default':'proxy'}
        self.assertEqual(list(ordered_rules(p)),[{'out':'proxy'}])
        plan=make_plan(p)
        self.assertEqual(plan['local_networks'],[])
        self.assertIn('disable $xgwLegacy',scripts(plan)['router-policy.rsc'])
        self.assertIn('enable $xgwLegacy',scripts(plan)['router-rollback.rsc'])
        self.assertEqual(scripts(plan,plan),{})

    def test_migration_preserves_existing_policy(self):
        old={'local_networks':['198.51.100.0/24'],'rules':[{'ip':['geoip:private'],'out':'direct'}]}
        new=editable_policy(old)
        self.assertNotIn('local_networks',new)
        self.assertEqual(local_networks(old),local_networks(new))
        self.assertEqual(old['rules'],new['rules'])
        self.assertEqual(editable_policy({'local_bypass':[]})['local_bypass'],[])
        for x in [{'local_bypass':['0.0.0.0/0']},{'local_bypass':['0.0.0.0/1','128.0.0.0/1']},
                  {'local_bypass':[],'local_networks':[]}]:
            with self.assertRaises(PolicyError):validate_policy(x)

    def test_tproxy_has_no_private_subnet_hardcoded_bypass(self):
        source=(Path(__file__).parent.parent/'entrypoint.sh').read_text()
        for net in ('10.0.0.0/8','192.168.0.0/16','172.16.0.0/12'):
            self.assertNotIn(net,source)
        self.assertIn('fib daddr type local return',source)
        self.assertIn('meta l4proto tcp tproxy',source)

    def test_profiles_order_and_global_default(self):
        p={'default':'proxy','rules':[{'ip':['geoip:ru'],'out':'direct'}], 'profiles':[
            {'name':'selective','sources':['192.168.88.10'],'default':'direct','rules':[{'domain':['domain:example.org'],'out':'proxy'}]},
            {'name':'block','sources':['192.168.88.70/32'],'default':'block','rules':[]}]}
        r=list(ordered_rules(p))
        self.assertIn('192.168.0.0/16',r[0]['ip'])
        self.assertEqual(r[1]['sourceIP'],['192.168.88.10/32'])
        self.assertEqual(r[2],{'sourceIP':['192.168.88.10/32'],'out':'direct'})
        self.assertEqual(r[3]['out'],'block')
        self.assertEqual(r[-2]['ip'],['geoip:ru'])
        self.assertEqual(r[-1],{'out':'proxy'})
        self.assertEqual(make_plan(p)['direct_networks'],[])

    def test_protocol_validation_and_default_templates(self):
        root=Path(__file__).parent.parent
        for name in ('policy.example.json','policy-profiles.example.json'):
            p=json.loads((root/name).read_text())
            validate_policy(p)
            for rules in [p['rules'],*[profile['rules'] for profile in p.get('profiles',[])]]:
                self.assertEqual(rules[0]['protocol'],['bittorrent'])
                self.assertEqual(rules[0]['out'],'block')
        for bad in (None, '', 'bittorrent', [], ['ssh'], ['vless'], ['HTTP'],
                    ['http','http'], [42], [{}]):
            with self.subTest(protocol=bad), self.assertRaises(PolicyError):
                validate_policy({'rules':[{'protocol':bad,'out':'block'}]})
        rule={'protocol':['http','tls','quic','bittorrent'],'out':'block'}
        validate_policy({'rules':[rule]})
        old={'rules':[],'default':'proxy'}
        self.assertEqual(editable_policy(old)['rules'],[])

    def test_protocol_rules_remain_in_xray(self):
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        from router_policy import configured_plan
        policy={'service':{'mode':'all','clients':[]},'local_bypass':[],'rules':[]}
        before=configured_plan(policy,target)
        policy['rules']=[{'protocol':['bittorrent'],'out':'block'},
                         {'protocol':['http'],'ip':['203.0.113.0/24'],'out':'direct'}]
        after=configured_plan(policy,target)
        self.assertEqual(before['generation'],after['generation'])
        self.assertEqual(after['direct_networks'],[])
        self.assertEqual(scripts(after,before),scripts(before,before))

    def test_overlapping_profiles(self):
        a={'name':'a','sources':['192.168.88.0/24'],'default':'proxy','rules':[]}
        b={'name':'b','sources':['192.168.88.10'],'default':'direct','rules':[]}
        with self.assertRaises(PolicyError): validate_policy({'profiles':[a,b]})
        with self.assertRaises(PolicyError): validate_policy({'profiles':[{**a,'rules':[{'sourceIP':['192.0.2.1'],'out':'direct'}]}]})
        with self.assertRaises(ValueError): make_plan({},client='192.168.88.69')

    def test_order_and_conditions(self):
        p={'default':'proxy','local_networks':['198.51.100.0/24'],'rules':[
            {'domain':['domain:example.org'],'out':'direct'},
            {'ip':['203.0.113.1','203.0.113.2'],'network':'tcp','out':'direct'},
            {'ip':['203.0.113.5/32'],'out':'direct'},
            {'domain':['domain:example.net'],'out':'block'},
            {'ip':['203.0.113.0/24'],'out':'direct'}]}
        plan=make_plan(p)
        self.assertIn('198.51.100.0/24',plan['local_networks'])
        self.assertIn('192.168.0.0/16',plan['local_networks'])
        self.assertEqual(plan['direct_networks'],['203.0.113.5/32'])

    def test_selective_never_bypasses_proxy_domain(self):
        p={'default':'direct','rules':[{'domain':['domain:example.net'],'out':'proxy'},{'ip':['203.0.113.0/24'],'out':'direct'}]}
        self.assertEqual(make_plan(p)['direct_networks'],[])
        self.assertEqual(make_plan({'default':'direct'})['direct_networks'],['0.0.0.0/0'])

    def test_geoip_never_exported(self):
        p={'rules':[{'ip':['geoip:private','geoip:ru','geoip:!ru','198.51.100.0/24'],'out':'direct'}]}
        plan=make_plan(p)
        self.assertEqual(plan['direct_networks'],['198.51.100.0/24'])
        self.assertIsNone(plan['geoip_sha256'])
        self.assertIn('GeoIP',plan['notes'][0])
        self.assertEqual(make_plan({'rules':[{'ip':['geoip:private'],'out':'direct'}]})['direct_networks'],[])

    def test_limit_no_partial_overflow(self):
        p={'local_bypass':[],'rules':[{'ip':['198.51.100.0/24','203.0.113.0/24'],'out':'direct'}]}
        self.assertEqual(make_plan(p,max_offload=1)['direct_networks'],[])

    def test_generation_and_rollback(self):
        p=make_plan({'rules':[{'ip':['198.51.100.0/24'],'out':'direct'}]})
        self.assertEqual(scripts(p,p),{})
        self.assertTrue(scripts(make_plan({'rules':[{'domain':['domain:example.com'],'out':'proxy'}]})))  # first schema-3 migration
        changed=scripts(p)
        self.assertEqual(set(changed),{'router-prepare.rsc','router-policy.rsc','router-rollback.rsc'})
        a=changed['router-policy.rsc']
        self.assertIn('XGW: disable LAN gate first',a)
        self.assertIn('place-before=$xgwAnchor',a)
        self.assertIn('action=accept protocol=tcp',a)
        self.assertIn('action=accept protocol=udp',a)
        self.assertNotIn('XGW-LAN gate"]',a)  # precise gate selector, not comment-only
        self.assertNotIn('/ip firewall address-list remove',a)
        self.assertNotIn('/ip route',a)
        self.assertNotIn('/system scheduler',a)
        self.assertNotIn('enable $xgwGate',a)
        self.assertIn('disable $xgwRule',changed['router-rollback.rsc'])
        self.assertIn('disable $xgwLegacy',a)
        self.assertIn('enable $xgwLegacy',changed['router-rollback.rsc'])
        self.assertIn('connection-mark="xgw-lan"',changed['router-prepare.rsc'])
        with self.assertRaises(ValueError): validate_plan({**p,'networks':[], 'generation':'wrong'})
        with self.assertRaises(ValueError): validate_plan({**p,'direct_networks':['\"; /ip firewall remove']})

    def test_schema3_rollback_to_schema3_keeps_legacy_disabled(self):
        old=make_plan({'local_bypass':['192.168.88.0/24']})
        new=make_plan({'local_bypass':['10.10.0.0/16']})
        r=scripts(new,old)
        self.assertIn('192.168.88.0/24',r['router-rollback.rsc'])
        self.assertNotIn('10.10.0.0/16',r['router-rollback.rsc'])
        self.assertIn('disable $xgwLegacy',r['router-rollback.rsc'])
        self.assertNotIn('enable $xgwLegacy',r['router-rollback.rsc'])

    def test_multi_client_modes_and_rollback(self):
        from router_policy import enable_rsc
        svc={'mode':'selected','clients':[{'name':'one','network':'192.168.88.10','enabled':True,'profile':None},
            {'name':'two','network':'192.168.88.26','enabled':False,'profile':None}]}
        p=make_plan({'service':svc,'rules':[{'ip':['192.0.2.8'],'out':'direct'}]})
        self.assertEqual(p['schema'],4)
        self.assertEqual(p['scope']['selected'],['192.168.88.10/32'])
        self.assertEqual(p['direct_networks'],[])
        r=scripts(p)
        self.assertIn('XGW-POLICY-clients-',r['router-policy.rsc'])
        self.assertIn('disabled=yes',r['router-policy.rsc'])
        self.assertNotIn('enable $xgwGate',r['router-policy.rsc'])
        self.assertIn('enable $xgwGate',r['router-enable.rsc'])
        self.assertIn('src-address=192.168.88.10/32',r['router-rollback.rsc'])
        self.assertIn('enable $xgwLegacy',r['router-rollback.rsc'])
        allp=make_plan({'service':{**svc,'mode':'all'}})
        self.assertEqual(allp['scope']['excluded'],['192.168.88.26/32'])
        a=scripts(allp,p)['router-policy.rsc']
        self.assertIn('src-address-list="!XGW-POLICY-excluded-',a)
        self.assertNotIn('interface-list=LAN',a)
        self.assertNotIn('bridge-guest',a)
        self.assertIn('wrong local generation',enable_rsc(allp))
        off=make_plan({'service':{**svc,'mode':'off'}})
        self.assertNotIn('router-enable.rsc',scripts(off,allp))
        self.assertIn('router-disable.rsc',scripts(off,allp))
        self.assertNotIn('router-enable.rsc',scripts(make_plan({'service':{'mode':'selected','clients':[]}})))
        self.assertNotIn('router-policy.rsc',scripts(p,p))
        with self.assertRaises(ValueError):validate_plan({**allp,'scope':{'mode':'all','selected':[],'excluded':[]}})

    def test_configured_router_plan_is_bound_to_target(self):
        from router_policy import configured_plan, render_target, devices_rsc
        target={'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'}
        p=configured_plan({'service':{'mode':'selected','clients':[{'name':'office','network':'10.9.0.9/32','enabled':True,'profile':None}]}},target)
        self.assertEqual(p['schema'],5)
        self.assertEqual(p['scope']['selected'],['10.9.0.9/32'])
        validate_plan(p)
        result=scripts(p)
        self.assertIn('in-interface="office-lan"',result['router-prepare.rsc'])
        self.assertIn('out-interface="proxy-net"',result['router-policy.rsc'])
        self.assertIn('name="office-xgw"',result['router-enable.rsc'])
        self.assertNotIn('192.168.88.10',str(result))
        self.assertNotIn('router-enable.rsc',scripts(configured_plan({},target)))
        self.assertIn('interface="office-lan"',render_target(devices_rsc(),target))
        different={**target,'container_name':'other'}
        with self.assertRaises(ValueError):scripts(configured_plan({},different),p)
        with self.assertRaises(ValueError):validate_plan({**p,'router':different})
        with self.assertRaises(ValueError):configured_plan({}, {**target,'lan_interface':'bad"; :error'})
        self.assertNotIn('router-policy.rsc',scripts(p,p))

    def test_explicit_device_profile_precedes_legacy_sources(self):
        p={'local_bypass':[],'service':{'mode':'all','clients':[
            {'name':'PC','network':'192.168.88.26','enabled':True,'profile':'office'}]},
            'profiles':[{'name':'legacy','sources':['192.168.88.0/24'],'default':'block','rules':[]},
                        {'name':'office','sources':[],'default':'proxy','rules':[]}]}
        rules=list(ordered_rules(p))
        self.assertEqual(rules[0],{'sourceIP':['192.168.88.26/32'],'out':'proxy'})
        self.assertEqual(rules[1],{'sourceIP':['192.168.88.0/24'],'out':'block'})
        with self.assertRaises(PolicyError):
            validate_policy({**p,'service':{'mode':'all','clients':[{'name':'bad','network':'0.0.0.0/0','enabled':True,'profile':None}]}})

    def test_compiler_cli_private_atomic_output(self):
        root=Path(__file__).parent.parent
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); links=d/'links.txt'; policy=d/'policy.json'; out=d/'release'
            fixture='vless://00000000-0000-4000-8000-000000000001@example.test:443?security=tls&type=tcp&encryption=none'
            links.write_text(fixture); policy.write_text(json.dumps({'local_bypass':['192.168.88.0/24'],'rules':[{'ip':['192.0.2.8'],'out':'direct'},{'ip':['192.168.89.0/24'],'out':'proxy'}]}))
            args=[sys.executable,str(root/'compile-policy.py'),'--links',str(links),'--policy',str(policy),'--output-dir',str(out)]
            proc=subprocess.run(args,capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            self.assertNotIn(fixture,proc.stdout+proc.stderr)
            self.assertEqual((out/'config-tproxy.json').stat().st_mode & 0o777,0o600)
            plan=json.loads((out/'router-plan.json').read_text())
            self.assertEqual(plan['config_sha256'],hashlib.sha256((out/'config-tproxy.json').read_bytes()).hexdigest())
            self.assertEqual(plan['direct_networks'],['192.0.2.8/32'])
            self.assertTrue((out/'router-policy.rsc').exists())
            rules=json.loads((out/'config-tproxy.json').read_text())['routing']['rules']
            self.assertEqual(rules[1]['ip'],['192.168.88.0/24'])
            self.assertEqual(rules[1]['outboundTag'],'direct')
            self.assertEqual(rules[3]['ip'],['192.168.89.0/24'])
            self.assertEqual(rules[3]['balancerTag'],'pool')
            self.assertEqual(plan['local_networks'],['192.168.88.0/24'])
            self.assertEqual(subprocess.run(args,capture_output=True).returncode,2)


if __name__=='__main__': unittest.main()
