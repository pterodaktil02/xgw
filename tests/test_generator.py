import importlib.util
import json
import os
import pathlib
import tempfile
import sys
import unittest
from urllib.parse import urlencode

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
spec = importlib.util.spec_from_file_location("gen", pathlib.Path(__file__).parent.parent / "make-config.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

def link(**kwargs):
    # Synthetic test values only; not a working VLESS credential.
    q={"security":"reality","type":"tcp","sni":"example.test","fp":"chrome",
       "pbk":"A"*43,"sid":"1234","flow":"xtls-rprx-vision"}
    q.update(kwargs)
    return "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?"+urlencode(q)+"#fixture"

def tls_link(**kwargs):
    q={"security":"tls","type":"xhttp","encryption":"none","sni":"tls.example.test",
       "host":"cdn.example.test","path":"/fixture","mode":"auto","alpn":"h2",
       "fp":"chrome","x_padding_bytes":"100-1000"}
    q.update(kwargs)
    return "vless://00000000-0000-4000-8000-000000000002@192.0.2.2:443?"+urlencode(q)+"#fixture"

class Tests(unittest.TestCase):
    def test_hysteria2_tls_and_salamander(self):
        n=gen.link_to_outbound('hy2://user%3Apass@node.example.test:443?obfs=salamander&obfs-password=synthetic&sni=site.example.test#Name',1)
        self.assertEqual(n['protocol'],'hysteria')
        self.assertEqual(n['streamSettings']['hysteriaSettings'],{'version':2,'auth':'user:pass'})
        self.assertEqual(n['streamSettings']['finalmask']['udp'][0]['type'],'salamander')
        self.assertEqual(n['streamSettings']['tlsSettings']['serverName'],'site.example.test')
        c=gen.build_config([link(),'hysteria2://synthetic@node.example.test'],{},'socks')
        self.assertEqual(c['burstObservatory']['subjectSelector'],['node-1','node-2'])
        self.assertEqual(c['outbounds'][-1]['settings']['port'],443)
        with self.assertRaises(gen.Insecure):gen.link_to_outbound('hy2://synthetic@node.example.test?insecure=1',1)
        with self.assertRaises(gen.Invalid):gen.link_to_outbound('hy2://synthetic@node.example.test?pinSHA256=abcdef',1)

    def test_hysteria2_exported_security_and_fingerprint(self):
        uri=('hysteria2://synthetic@node.example.test:443?security=tls&fp=chrome&'
             'alpn=h3&obfs=salamander&obfs-password=synthetic&sni=site.example.test')
        n=gen.link_to_outbound(uri,1)
        stream=n['streamSettings']
        self.assertEqual(stream['network'],'hysteria')
        self.assertEqual(stream['security'],'tls')
        self.assertEqual(stream['tlsSettings'],{'serverName':'site.example.test','fingerprint':'chrome','alpn':['h3']})
        self.assertEqual(stream['finalmask']['udp'][0]['settings']['password'],'synthetic')
        for bad in (uri.replace('security=tls','security=none'),uri.replace('security=tls','security=reality'),uri+'&insecure=1'):
            with self.assertRaises(gen.Invalid):gen.link_to_outbound(bad,1)

    def test_socks_is_local_only(self):
        c=gen.build_config([link()], {}, "socks")
        self.assertEqual(len(c["inbounds"]),1)
        self.assertEqual(c["inbounds"][0]["listen"],"127.0.0.1")
        self.assertEqual(c["routing"]["rules"][0]["balancerTag"],"probe-pool")
        self.assertEqual(c["routing"]["balancers"][1]["fallbackTag"],"block")

    def test_tproxy_with_two_nodes(self):
        c=gen.build_config([link(),link()], {"expected":2,"rules":[{"ip":["geoip:ru"],"out":"direct"}]}, "tproxy")
        self.assertEqual(c["inbounds"][1]["settings"]["allowedNetwork"],"tcp,udp")
        self.assertEqual(c["inbounds"][1]["streamSettings"]["sockopt"]["tproxy"],"tproxy")
        self.assertEqual(c["outbounds"][2]["streamSettings"]["network"],"raw")
        self.assertEqual(c["routing"]["rules"][1]["outboundTag"],"direct")
        self.assertEqual(c["routing"]["rules"][-1]["balancerTag"],"pool")
        self.assertEqual(c["routing"]["balancers"][0]["strategy"]["settings"]["expected"],2)
        self.assertIn("burstObservatory",c)

    def test_application_protocol_routing(self):
        policy = {"local_bypass": [], "rules": [
            {"protocol": ["bittorrent"], "out": "block"},
            {"protocol": ["http", "tls", "quic"], "network": "tcp,udp", "out": "direct"},
            {"protocol": ["tls"], "out": "block", "enabled": False},
        ], "profiles": [{"name": "office", "sources": ["192.168.10.5"],
                           "default": "proxy", "rules": [{"protocol": ["bittorrent"], "out": "block"}]}]}
        c=gen.build_config([link()],policy,"tproxy")
        self.assertTrue(c["inbounds"][1]["sniffing"]["enabled"])
        rules=c["routing"]["rules"]
        self.assertEqual(rules[1], {"type":"field", "inboundTag":["lan-tproxy"],
                         "sourceIP":["192.168.10.5/32"], "protocol":["bittorrent"], "outboundTag":"block"})
        self.assertEqual(rules[3], {"type":"field", "inboundTag":["lan-tproxy"],
                         "protocol":["bittorrent"], "outboundTag":"block"})
        self.assertEqual(rules[4]["protocol"], ["http", "tls", "quic"])
        self.assertEqual(rules[4]["network"], "tcp,udp")
        self.assertEqual(rules[4]["outboundTag"], "direct")
        self.assertEqual(rules[5]["balancerTag"], "pool")  # disabled rule omitted
        self.assertEqual(len(gen.build_config([link()],policy,"socks")["routing"]["rules"]),1)

    def test_xhttp(self):
        c=gen.build_config([link(type="xhttp",flow="",path="/x",host="host.example",mode="auto",extra='{"scMaxConcurrentPosts":4}')],{},"socks")
        self.assertEqual(c["outbounds"][2]["streamSettings"]["xhttpSettings"]["path"],"/x")
        self.assertIn("extra",c["outbounds"][2]["streamSettings"]["xhttpSettings"])

    def test_tls_xhttp_subscription_variants_mixed_with_reality(self):
        forms = [
            tls_link(extra=json.dumps({"headers":{"X-Test":"fixture"},
                     "mode":"auto","uplinkHTTPMethod":"POST","xPaddingBytes":"100-1000"})),
            tls_link(extra=json.dumps({"mode":"auto","xPaddingBytes":"100-1000"})),
            tls_link(alpn="h2,h3",fp="",extra=json.dumps({"headers":{"X-Test":"fixture"},
                     "mode":"auto","xPaddingBytes":"100-1000"})),
            link(),
        ]
        # Model multiple independent subscription downloads, with one overlap.
        from subscriptions import expand_sources
        import base64
        subs = {"https://example.test/a": ("\n".join(forms[:3])).encode(),
                "https://example.test/b": base64.b64encode(("\n".join(forms[2:])).encode())}
        nodes, skipped, count = expand_sources(list(subs), subs.__getitem__)
        self.assertEqual((len(nodes),skipped,count),(4,0,2))
        c=gen.build_config(nodes,{},"socks")
        streams=[n["streamSettings"] for n in c["outbounds"][2:]]
        self.assertEqual(streams[0]["tlsSettings"],
                         {"serverName":"tls.example.test","alpn":["h2"],"fingerprint":"chrome"})
        self.assertEqual(streams[0]["xhttpSettings"]["extra"],
                         {"headers":{"X-Test":"fixture"},"uplinkHTTPMethod":"POST","xPaddingBytes":"100-1000"})
        self.assertEqual(streams[1]["xhttpSettings"]["mode"],"auto")
        self.assertEqual(streams[2]["tlsSettings"]["alpn"],["h2","h3"])
        self.assertNotIn("fingerprint",streams[2]["tlsSettings"])
        self.assertNotIn("allowInsecure",streams[2]["tlsSettings"])
        self.assertEqual(streams[3]["security"],"reality")
        self.assertEqual(c["outbounds"][-1]["settings"]["vnext"][0]["users"][0]["flow"],"xtls-rprx-vision")
        self.assertEqual(c["burstObservatory"]["subjectSelector"],["node-1","node-2","node-3","node-4"])

    def test_xhttp_extra_outer_fields_and_padding_alias(self):
        x=gen.link_to_outbound(tls_link(extra=json.dumps({"mode":"auto","path":"/fixture",
             "host":"cdn.example.test","x_padding_bytes":"100-1000"})), 1)["streamSettings"]["xhttpSettings"]
        self.assertEqual(x,{"mode":"auto","path":"/fixture","host":"cdn.example.test",
                            "extra":{"xPaddingBytes":"100-1000"}})

    def test_xhttp_inconsistent_duplicates_are_rejected(self):
        for extra in ({"mode":"stream-up"},{"path":"/different"},{"host":"different.example.test"},
                      {"xPaddingBytes":"10-20"},{"xPaddingBytes":False}):
            with self.subTest(extra=extra), self.assertRaises(gen.Invalid):
                gen.link_to_outbound(tls_link(extra=json.dumps(extra)), 1)

    def test_tls_does_not_accept_insecure_options(self):
        for options in ({"allowInsecure":"1"},{"pbk":"A"*43},{"alpn":"h2,,h3"}):
            with self.subTest(options=options), self.assertRaises(gen.Invalid):
                gen.link_to_outbound(tls_link(**options),1)

    def test_reality_xhttp_and_tls_raw(self):
        a=gen.link_to_outbound(link(type="xhttp",flow="",path="/x",x_padding_bytes="100-1000"),1)
        self.assertEqual(a["streamSettings"]["security"], "reality")
        self.assertEqual(a["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"], "100-1000")
        q=urlencode({"security":"tls","type":"tcp","sni":"example.test","flow":"xtls-rprx-vision"})
        b=gen.link_to_outbound("vless://00000000-0000-4000-8000-000000000001@example.test:443?"+q,2)
        self.assertEqual(b["streamSettings"],{"security":"tls","network":"raw",
            "tlsSettings":{"serverName":"example.test"}})

    def test_finalmask_and_grpc(self):
        fm = {"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","interval":"10-20"}}]}
        raw = gen.link_to_outbound(link(fm=json.dumps(fm)),1)["streamSettings"]
        self.assertEqual(raw["finalmask"],fm)
        q = {"security":"tls","type":"grpc","encryption":"none","sni":"example.test",
             "fp":"chrome","alpn":"h2","mode":"multi","serviceName":"test",
             "authority":"example.test","fm":json.dumps(fm)}
        uri = "vless://00000000-0000-4000-8000-000000000003@example.test:443?"+urlencode(q)
        g = gen.link_to_outbound(uri,2)["streamSettings"]
        self.assertEqual(g["network"],"grpc")
        self.assertEqual(g["grpcSettings"],{"serviceName":"test","multiMode":True,"authority":"example.test"})
        self.assertEqual(g["finalmask"],fm)
        q["mode"]="gun"
        uri = "vless://00000000-0000-4000-8000-000000000003@example.test:443?"+urlencode(q)
        self.assertFalse(gen.link_to_outbound(uri,2)["streamSettings"]["grpcSettings"]["multiMode"])

    def test_finalmask_invalid_not_discarded(self):
        for value in ("not-json","[]",'{"tcp":"bad"}','{"tcp":[{}]}'):
            with self.subTest(value=value), self.assertRaises(gen.Invalid):
                gen.link_to_outbound(link(fm=value),1)

    def test_insecure_skip_explicit(self):
        bad = "vless://00000000-0000-4000-8000-000000000004@example.test:443?security=none&type=tcp&encryption=none"
        with self.assertRaises(gen.Insecure):
            gen.build_config([bad,link()],{},"socks")
        c = gen.build_config([bad,link()],{},"socks",skip_insecure=True)
        self.assertEqual(c["burstObservatory"]["subjectSelector"],["node-2"])
        with self.assertRaises(gen.Invalid):
            gen.build_config([bad],{},"socks",skip_insecure=True)
        with self.assertRaises(gen.Invalid):
            gen.build_config([bad,link(unsupported="no")],{},"socks",skip_insecure=True)

    def test_pool_with_46_entries(self):
        # Synthetic transport mix with two explicitly unencrypted entries.
        fm = json.dumps({"tcp":[],"udp":[]})
        grpc = ("vless://00000000-0000-4000-8000-000000000003@example.test:443?"+
                urlencode({"security":"tls","type":"grpc","serviceName":"test",
                           "mode":"gun","fm":fm}))
        bad = "vless://00000000-0000-4000-8000-000000000004@example.test:443?security=none&type=tcp&encryption=none"
        entries = [tls_link()]*5 + [link(fm=fm)]*27 + [grpc]*12 + [bad]*2
        for i in range(len(entries)):
            entries[i] = entries[i].split("#")[0] + "#fixture-" + str(i)
        c = gen.build_config(entries,{},"socks",skip_insecure=True)
        self.assertEqual(len(entries),46)
        self.assertEqual(len(c["outbounds"]),46)  # 44 VLESS + direct/block
        self.assertEqual(len(c["burstObservatory"]["subjectSelector"]),44)
        with self.assertRaises(gen.Invalid):
            gen.build_config([link()]*65,{},"socks")

    def test_selective(self):
        c=gen.build_config([link()],{"default":"direct","rules":[{"domain":["domain:example.org"],"out":"proxy"}]},"tproxy")
        self.assertEqual(c["routing"]["rules"][2]["balancerTag"],"pool")
        self.assertEqual(c["routing"]["rules"][-1]["outboundTag"],"direct")

    def test_failure_fallback_no_false_positive(self):
        c=gen.build_config([link()],{"fallback":"direct","strategy":"leastPing"},"socks")
        self.assertEqual(c["routing"]["balancers"][0]["fallbackTag"],"direct")
        self.assertEqual(c["routing"]["balancers"][1]["fallbackTag"],"block")
        self.assertIn("observatory",c)

    def test_unknown_options_rejected(self):
        with self.assertRaises(gen.Invalid):
            gen.build_config([link(unsupported="not-printed")],{},"socks")

    def test_invalid_key_sid_flow(self):
        for args in ({"pbk":"bad"},{"sid":"123"},{"type":"ws"},{"type":"xhttp"}):
            with self.subTest(args=args), self.assertRaises(gen.Invalid):
                gen.build_config([link(**args)],{},"socks")

    def test_private_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"config.json"
            gen.write_private(p,{"example":True})
            self.assertEqual(json.loads(p.read_text()),{"example":True})
            self.assertEqual(os.stat(p).st_mode & 0o777,0o600)

    def test_invalid_expected(self):
        with self.assertRaises(gen.Invalid):
            gen.build_config([link()],{"expected":2},"socks")

    def test_rule_must_have_condition(self):
        with self.assertRaises(gen.Invalid):
            gen.build_config([link()],{"rules":[{"out":"direct"}]},"tproxy")

if __name__=="__main__":
    unittest.main()
