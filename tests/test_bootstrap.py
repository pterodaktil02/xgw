import unittest
from router_policy import bootstrap_check_rsc, bootstrap_rsc, render_target, status_rsc

class BootstrapWizardTests(unittest.TestCase):
    def test_inventory_read_only(self):
        r = bootstrap_check_rsc()
        for state in ('BASE-MISSING', 'EMPTY', 'PARTIAL', 'READY', 'ACTIVE'):
            self.assertIn(state, r)
        for command in ('/ip firewall mangle add', '/ip firewall filter add', '/routing table add', '/system script add', '/ip firewall mangle enable'):
            self.assertNotIn(command, r)
        self.assertIn('XGW-BOOTSTRAP-END', r)

    def test_guard_before_mutation_and_gate_disabled(self):
        r = bootstrap_rsc()
        mutation = r.index('/routing table add')
        self.assertLess(r.index('missing base isolation anchors'), mutation)
        self.assertLess(r.index('existing or partial installation'), mutation)
        self.assertLess(r.index('container IP mismatch'), mutation)
        self.assertIn('in-interface=bridge disabled=yes comment="XGW-TEST gate"', r)
        self.assertNotIn('/ip firewall mangle enable', r)
        self.assertIn('XGW-TEST-watchdog', r)
        self.assertIn('__XGW_IP__', r)

    def test_custom_target(self):
        for r in (bootstrap_rsc(), bootstrap_check_rsc()):
            v=render_target(r, {'lan_interface':'office-lan','container_bridge':'proxy-net','container_name':'office-xgw'})
            self.assertIn('in-interface="office-lan"', v)
            self.assertIn('in-interface="proxy-net"', v)
            self.assertIn('name="office-xgw"', v)
            self.assertNotIn('in-interface=bridge', v)


    def test_step_specific_reports_and_error_handling(self):
        first = bootstrap_check_rsc()
        verify = bootstrap_check_rsc(2)
        install = bootstrap_rsc()
        self.assertIn('XGW-BOOTSTRAP-STEP|1', first)
        self.assertNotIn('XGW-BOOTSTRAP-STEP|2', first)
        self.assertIn('XGW-BOOTSTRAP-STEP|2', verify)
        self.assertNotIn('/routing table add', verify)
        self.assertLess(install.index(':onerror xgwError in='), install.index('/routing table add'))
        self.assertLess(install.index('XGW-BOOTSTRAP-ERROR|'), install.index('XGW-BOOTSTRAP-STEP|2'))
        self.assertLess(install.index('XGW-BOOTSTRAP-STEP|2'), install.index('XGW-BOOTSTRAP-END'))
        self.assertEqual(install.count('XGW-BOOTSTRAP-END'), 1)
        self.assertNotIn('XGW-BOOTSTRAP-STEP|1', install)
        with self.assertRaises(ValueError):
            bootstrap_check_rsc(3)

    def test_gate_insertion_with_or_without_existing_rules(self):
        r = bootstrap_rsc()
        self.assertIn(':foreach xgwID in=[/ip firewall mangle find where chain=prerouting]', r)
        self.assertIn('place-before=$xgwBefore', r)
        self.assertNotIn('comment!~', r)
        self.assertNotIn('choose insertion position manually', r)
        self.assertEqual(r.count('disabled=yes comment="XGW-TEST gate"'), 2)


    def test_status_rsc_unique_ipv4_and_bounded_reads(self):
        r=status_rsc()
        self.assertIn('[:toip $xgwRaw]',r)
        self.assertIn('[:typeof $xgwIP] = "ip"',r)
        self.assertIn('[:len $xgwSeen] < 512',r)
        self.assertIn('$xgwCount < 8192',r)
        self.assertIn('XGW-SKIPPED|',r)
        self.assertIn(':foreach xgwKey,xgwValue in=$xgwSeen',r)
