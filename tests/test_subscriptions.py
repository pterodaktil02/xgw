import base64
import pathlib
import sys
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from subscriptions import parse_subscription, expand_sources, SubscriptionError, https_url, HTTPSRedirectOnly

V = "vless://00000000-0000-4000-8000-000000000001@example.test:443?security=reality"
W = "vmess://ZmFrZQ=="
URL = "https://example.test/sub/synthetic-secret-not-to-be-printed"

class Subscriptions(unittest.TestCase):
    def test_hysteria_and_unknown_inventory(self):
        from subscriptions import subscription_nodes
        h="hy2://secret@example.test"
        payload=(h+"\nunknown://sample").encode()
        self.assertEqual(subscription_nodes(payload),[h,"unknown://sample"])
        self.assertEqual(parse_subscription(payload),([h],1))
        self.assertEqual(expand_sources([h]),([h],0,0))

    def test_plain_mixed(self):
        self.assertEqual(parse_subscription((V+"\r\n"+W+"\n").encode()),([V],1))

    def test_base64_standard(self):
        self.assertEqual(parse_subscription(base64.b64encode((V+"\n"+W).encode())),([V],1))

    def test_base64_urlsafe_unpadded(self):
        self.assertEqual(parse_subscription(base64.urlsafe_b64encode(V.encode()).rstrip(b"=")),([V],0))

    def test_combining_sources_exact_dedup(self):
        self.assertEqual(expand_sources([V,URL],lambda _: (V+"\n"+W).encode()),([V],1,1))

    def test_html_or_json_rejected(self):
        for v in (b"<html>not a subscription</html>", b'{"outbounds":[]}'):
            with self.assertRaises(SubscriptionError):
                parse_subscription(v)

    def test_https_only(self):
        for url in ("http://example.test/sub", "https://user:pass@example.test/sub"):
            with self.assertRaises(SubscriptionError):
                https_url(url)

    def test_no_vless(self):
        with self.assertRaises(SubscriptionError):
            parse_subscription(W.encode())

    def test_error_no_url(self):
        def fake(_):
            raise SubscriptionError("download failed")
        with self.assertRaises(SubscriptionError) as cm:
            expand_sources([URL],fake)
        self.assertNotIn(URL,str(cm.exception))

if __name__ == "__main__":
    unittest.main()
