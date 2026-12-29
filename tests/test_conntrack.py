import unittest
from pathlib import Path
from router_policy import (
    status_rsc, gate_status_rsc, prepare_rsc,
    bootstrap_rsc, wizard_action_rsc,
)


class ConntrackTests(unittest.TestCase):
    def test_status_retries(self):
        r = status_rsc()
        self.assertIn(":for xgwAttempt from=1 to=3", r)
        self.assertIn(":onerror xgwScanError in={", r)
        self.assertIn(":foreach xgwFlow in=$xgwFlows", r)
        self.assertIn("XGW-TRUNCATED", r)

    def test_gate_status_independent(self):
        r = gate_status_rsc()
        self.assertNotIn("firewall connection", r)
        self.assertIn("XGW-STATUS|", r)
        self.assertIn("XGW-END", r)

    def test_cleanup_retries(self):
        for r in (
            prepare_rsc(),
            bootstrap_rsc(),
            Path("update.rsc").read_text(),
        ):
            rounds = 10 if "XGW-UPDATE-PREFLIGHT-OK" in r else 3
            self.assertIn(f":for xgwTry from=1 to={rounds}", r)
            self.assertIn(":onerror xgwCleanError in={", r)
            self.assertNotIn("in=[/ip firewall connection find", r)

    def test_activation_rollback(self):
        r = wizard_action_rsc(
            "{\n  /ip firewall mangle enable $gate\n}",
            gate_status_rsc(),
            "release-" + "0"*32, 8, False,
        )
        self.assertIn("XGW-ROLLBACK|gate disabled", r)
        self.assertIn("XGW-ROLLBACK-ERROR|", r)
        self.assertNotIn("firewall connection", r)

    def test_usb_tar_discovery(self):
        for name in ("install.rsc", "update.rsc"):
            r = Path(name).read_text()
            self.assertIn("xgwMatches", r)
            self.assertIn("xgwSuffix", r)
            self.assertIn("Expected exactly one matching ARM64 TAR", r)
