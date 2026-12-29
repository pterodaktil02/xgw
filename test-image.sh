#!/bin/sh
# Offline smoke test of the actual ARM64 image, including the shipped Xray.
# Synthetic endpoints and credentials are NOT real. No outgoing network.
set -eu
TAG=${1:-xgw:0.9.1}
docker run --rm --platform linux/arm64 --network none \
  --entrypoint /bin/sh "$TAG" -ec '
umask 077
cd "$(mktemp -d)"
cat > links.txt <<LINKS
vless://00000000-0000-4000-8000-000000000002@192.0.2.2:443?security=tls&type=xhttp&encryption=none&sni=tls.example.test&host=cdn.example.test&path=%2Ffixture&mode=auto&alpn=h2&fp=chrome#fixture-vless
hy2://synthetic@node.example.test:443?security=tls&obfs=salamander&obfs-password=synthetic&sni=site.example.test#fixture-hy2
LINKS
cat > policy.json <<POLICY
{"default":"proxy","rules":[{"ip":["geoip:ru"],"out":"direct"}],"service":{"mode":"off","clients":[]}}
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
