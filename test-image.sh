#!/bin/sh
# Offline smoke test of the actual ARM64 image, including the shipped Xray.
# Synthetic endpoints and credentials are NOT real. No outgoing network.
set -eu
TAG=${1:-xgw:0.9.4}
docker run --rm --platform linux/arm64 --network none \
  --entrypoint /bin/sh "$TAG" -ec '
umask 077
cd "$(mktemp -d)"
test -s /usr/local/share/xgw/LICENSE
test -s /usr/local/share/xgw/THIRD_PARTY_NOTICES.md
for notice in MPL-2.0.txt Go-LICENSE.txt Go-PATENTS.txt go-version.txt alpine-packages.txt bundled-geo.sha256; do
  test -s "/usr/local/share/xgw/licenses/$notice"
done
sha256sum -c /usr/local/share/xgw/licenses/bundled-geo.sha256
cat > links.txt <<LINKS
vless://00000000-0000-4000-8000-000000000002@192.0.2.2:443?security=tls&type=xhttp&encryption=none&sni=tls.example.test&host=cdn.example.test&path=%2Ffixture&mode=auto&alpn=h2&fp=chrome#fixture-vless
hy2://synthetic@node.example.test:443?security=tls&obfs=salamander&obfs-password=synthetic&sni=site.example.test#fixture-hy2
LINKS
cat > policy.json <<POLICY
{"default":"proxy","rules":[{"protocol":["bittorrent"],"out":"block"},{"ip":["geoip:ru"],"out":"direct"}],"service":{"mode":"off","clients":[]}}
POLICY
cat > target.json <<TARGET
{"lan_interface":"office-lan","container_bridge":"proxy-net","container_name":"office-xgw"}
TARGET
python3 /usr/local/share/xgw/compile-policy.py --links links.txt --policy policy.json --router-settings target.json --output-dir release --skip-insecure
jq -e ".schema == 5 and .scope.mode == \"off\"" release/router-plan.json >/dev/null
test ! -e release/router-enable.rsc
for mode in socks tproxy; do
  jq -e "([.outbounds[] | select(.protocol == \"vless\")] | length == 1) and ([.outbounds[] | select(.protocol == \"hysteria\")] | length == 1)" "release/config-$mode.json" >/dev/null
  xray run -test -config "release/config-$mode.json"
done
# Exercise the compiled protocol rule using the actual shipped core. The
# local SOCKS fixture keeps production sniffing but needs no TProxy privileges.
python3 - <<PY
import json, socket, subprocess, time

def read_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            raise AssertionError("unexpected SOCKS EOF")
        data += part
    return data

production = json.load(open("release/config-tproxy.json"))
lan = next(i for i in production["inbounds"] if i["tag"] == "lan-tproxy")
block = next(r for r in production["routing"]["rules"] if r.get("protocol") == ["bittorrent"])
assert block["outboundTag"] == "block" and lan["sniffing"]["enabled"]
assert not any("protocol" in r for r in json.load(open("release/config-socks.json"))["routing"]["rules"])
with socket.socket() as reserve:
    reserve.bind(("127.0.0.1", 0))
    port = reserve.getsockname()[1]
with socket.socket() as peer:
    peer.bind(("127.0.0.1", 0))
    peer.listen(2)
    peer.settimeout(8)
    addr = peer.getsockname()
    config = {"log":{"loglevel":"warning"},
              "inbounds":[{"tag":"lan-tproxy","listen":"127.0.0.1","port":port,
                           "protocol":"socks","settings":{"auth":"noauth"},"sniffing":lan["sniffing"]}],
              "outbounds":[o for o in production["outbounds"] if o["tag"] in ("block","direct")],
              "routing":{"rules":[block,{"type":"field","inboundTag":["lan-tproxy"],"outboundTag":"direct"}]}}
    with open("protocol-test.json","w") as f:
        json.dump(config,f)
    core = subprocess.Popen(["xray","run","-config","protocol-test.json"])
    try:
        for _ in range(80):
            if core.poll() is not None:
                raise AssertionError("protocol fixture Xray exited")
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=1):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("protocol fixture Xray not ready")

        def connect(payload):
            client = socket.create_connection(("127.0.0.1",port),timeout=8)
            try:
                client.sendall(bytes([5,1,0]))
                assert read_exact(client,2) == bytes([5,0])
                client.sendall(bytes([5,1,0,1])+socket.inet_aton(addr[0])+addr[1].to_bytes(2,"big"))
                answer=read_exact(client,4)
                assert answer[:2] == bytes([5,0]), answer
                if answer[3] == 3:
                    read_exact(client,read_exact(client,1)[0]+2)
                else:
                    read_exact(client,{1:6,4:18}[answer[3]])
                client.sendall(payload)
                return client
            except BaseException:
                client.close()
                raise

        # First confirm the identical destination is reachable over the test proxy.
        http=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
        with connect(http) as client:
            incoming, _ = peer.accept()
            with incoming:
                incoming.settimeout(8)
                assert read_exact(incoming,len(http)) == http
        # Standard unencrypted handshake, no real swarm, tracker or network.
        handshake=bytes([19])+b"BitTorrent protocol"+bytes(48)
        with connect(handshake) as client:
            try:
                assert client.recv(1) == b"", "BitTorrent not closed"
            except ConnectionResetError:
                pass
        peer.settimeout(.5)
        try:
            unexpected, _ = peer.accept()
        except socket.timeout:
            pass
        else:
            unexpected.close()
            raise AssertionError("BitTorrent payload reached direct destination")
    finally:
        core.terminate()
        try:
            core.wait(timeout=5)
        except subprocess.TimeoutExpired:
            core.kill();core.wait()
print("XGW APPLICATION PROTOCOL SMOKE: OK (HTTP passes, BitTorrent blocked)")
PY
# Query the actual running core with no external network. Round-robin exposes
# configured candidates even before probes complete.
jq ".routing.balancers[].strategy = {\"type\":\"roundRobin\"}" release/config-socks.json > live.json
xray run -config live.json > core.log 2>&1 &
core=$!
trap "kill $core 2>/dev/null || true" EXIT
for i in 1 2 3 4 5; do
  if xray api bi --server=127.0.0.1:11112 --timeout=1 --json probe-pool > balance.json 2>/dev/null; then break; fi
  sleep 1
done
python3 -c "import runpy,json; w=runpy.run_path(\"/usr/local/bin/xgw-web\"); c=json.load(open(\"live.json\")); tags=[n[\"tag\"] for n in c[\"outbounds\"] if n[\"protocol\"] in (\"vless\",\"hysteria\")]; b=w[\"parse_balancer\"](json.load(open(\"balance.json\")),tags); assert b and set(b[\"tags\"])==set(tags), b"
curl -fsS --noproxy "*" http://127.0.0.1:11111/debug/vars > metrics.json
python3 -c "import sys,json; sys.path.insert(0,\"/usr/local/share/xgw\"); from telemetry import outbound_counters; assert \"direct\" in outbound_counters(json.load(open(\"metrics.json\")),{\"direct\":\"direct\"})"
# Verify the prebuilt indexes against the REAL bundled assets, and time
# native category/record/reverse queries. The test MUST NOT rebuild indexes.
python3 - <<PY
import sys,pathlib,hashlib,time
sys.path.insert(0,"/usr/local/share/xgw")
from geo_browser import GeoBrowser,index_valid
browser=GeoBrowser()
base=pathlib.Path("/usr/local/share/xray")
for kind,category,match in [("geoip","ru","77.88.8.8"),("geosite","cn","www.example.org")]:
    path=base/(kind+".dat")
    with path.open("rb") as f: sha=hashlib.file_digest(f,"sha256").hexdigest()
    assert index_valid(path.with_suffix(".idx"),kind,sha,path.stat().st_size)
    for req in [{"action":"categories","limit":1},{"action":"records","category":category,"limit":1},{"action":"reverse","match":match}]:
        start=time.monotonic()
        result=browser.browse(kind,path,sha,req,sha)
        if req["action"]!="reverse": assert result["total"]>0
        print("XGW GEO QUERY:",kind,req["action"],round(time.monotonic()-start,3),"s",result["total"],flush=True)
PY
echo "XGW GEODATA BROWSER SMOKE: OK"
echo "XGW BALANCER AND TRAFFIC API SMOKE: OK"
echo "XGW IMAGE SMOKE: OK (real Xray syntax, two modes, VLESS and Hysteria2)"
'

# Check the actual shipped nftables syntax and JSON once in an isolated netns.
docker run --rm --platform linux/arm64 --network none --cap-add NET_ADMIN \
  --entrypoint /bin/sh "$TAG" -ec '
/usr/local/bin/xgw-traffic-setup lo
nft insert rule ip xgw_traffic ingress iifname lo meta mark set 0x166
busybox ping -c 1 -W 2 127.0.0.1 >/dev/null
nft -j list table ip xgw_traffic > /tmp/traffic.json
python3 -c "import sys,json; sys.path.insert(0,\"/usr/local/share/xgw\"); from telemetry import nft_counters; assert nft_counters(json.load(open(\"/tmp/traffic.json\")))[\"127.0.0.1\"][0] > 0"
echo "XGW NFT ACCOUNTING SMOKE: OK"
'
