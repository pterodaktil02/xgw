"""Static deployment checks. RouterOS syntax/runtime is tested on hardware."""
import json,re,unittest
from pathlib import Path
ROOT=Path(__file__).parent.parent

class InstallTests(unittest.TestCase):
    def test_seed_and_bootstrap_are_fail_closed(self):
        src=(ROOT/'install.rsc').read_text()
        match=re.search(r'/file set \[find where name=\$xgwConfig\] contents="(.*)"',src)
        self.assertIsNotNone(match)
        seed=json.loads(match[1].replace(r'\"','"'))
        self.assertEqual(seed['outbounds'],[{'tag':'block','protocol':'blackhole'}])
        self.assertEqual([(n['tag'],n['port']) for n in seed['inbounds']],[('probe-socks',1080),('lan-tproxy',12345)])
        self.assertIn(':local xgwAllow ""',src)
        self.assertNotIn('jump-target=xgw-test',src)
        self.assertNotIn('new-routing-mark=to-xgw',src)
        for anchor in ('XGW-PILOT forward drop','XGW-PILOT inbound drop','XGW-PILOT bypass PBR','XGW-PILOT panel bypass PBR'):
            self.assertIn(anchor,src)
        self.assertIn('src-address-list=XGW-MGMT dst-address=$xgwRouterIP',src)
        self.assertIn('/file remove $h',src)
        self.assertIn('XGW_INSTALL_BOOTSTRAP',src)

    def test_management_wan_block_and_source_acl(self):
        src=(ROOT/'install.rsc').read_text()
        self.assertIn('action=drop in-interface-list=$xgwWAN out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop"',src)
        self.assertLess(src.index('XGW-PANEL WAN drop'),src.index('XGW-PILOT WAN allow'))
        for label in ('XGW-PANEL management inbound','XGW-PANEL management return','XGW-PANEL management PBR bypass','XGW-PANEL LAN HTTPS'):
            rule=next(line for line in src.splitlines() if 'comment="'+label+'"' in line and ' add chain=' in line)
            self.assertIn('interface-list=$xgwNotWAN',rule)
            self.assertIn('address-list=XGW-MGMT',rule)
            self.assertNotIn('interface=$xgwLAN',rule)

    def test_update_downloads_before_stopping_and_never_enables_gate(self):
        src=(ROOT/'update.rsc').read_text()
        self.assertIn(':local xgwSource "auto"',src)
        self.assertIn('remote-image=$image check-certificate=yes',src)
        self.assertIn('file=$xgwTar',src)
        self.assertIn('mountlists=$mounts envlists=$envs',src)
        self.assertLess(src.index('remote-image=$image'),src.index('/ip firewall mangle disable $gate'))
        self.assertLess(src.index('/ip firewall mangle disable $gate'),src.index('/container stop $old'))
        self.assertLess(src.index('/container stop $old'),src.index('/container start $next'))
        self.assertNotIn('/ip firewall mangle enable',src)
        self.assertNotIn('/container remove',src)
        self.assertIn('XGW-ROLLBACK-REQUESTED',src)
        self.assertIn('[:len [/ip firewall mangle find where comment="XGW-TEST gate" or jump-target="xgw-test"]]',src)

    def test_rollback_preserves_data_and_never_activates(self):
        src=(ROOT/'rollback.rsc').read_text()
        self.assertLess(src.index('/ip firewall mangle disable $gate'),src.index('/container stop $current'))
        self.assertLess(src.index('/container stop $current'),src.index('/container start $previous'))
        self.assertNotIn('/ip firewall mangle enable',src)
        self.assertNotIn('/container remove',src)

if __name__=='__main__': unittest.main()
