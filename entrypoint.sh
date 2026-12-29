#!/bin/sh
# Stage 0: standalone SOCKS health test. Stage 1: IPv4 TProxy in our netns.
set -eu
CONFIG="${XGW_CONFIG:-/config/config.json}"
MODE="${XGW_MODE:-socks}"

case "$MODE" in
  socks|tproxy) ;;
  *) echo "Invalid XGW_MODE (socks/tproxy)" >&2; exit 64 ;;
esac
test -s "$CONFIG" || { echo "Missing Xray config: $CONFIG" >&2; exit 66; }

# Block direct access to transparent inbound; all rules are scoped to this
# container namespace. In stage 0 the nft/IP policy setup is skipped so
# Xray can be tested independently (config generator binds SOCKS to loopback
# and omits the transparent inbound in this mode).
# Refuse a mode/config mismatch, especially a public TProxy inbound without
# the corresponding namespace firewall.
jq -e --arg mode "$MODE" '
  (.inbounds | type == "array") and
  ([.inbounds[] | select(.tag=="probe-socks" and .listen=="127.0.0.1" and .port==1080 and .protocol=="socks")] | length == 1) and
  (if $mode=="socks" then (.inbounds | length == 1)
   else ((.inbounds | length == 2) and
         ([.inbounds[] | select(.tag=="lan-tproxy" and .listen=="0.0.0.0" and .port==12345 and .protocol=="tunnel")] | length == 1))
   end)' "$CONFIG" >/dev/null || { echo "Config/inbound mode mismatch" >&2; exit 65; }

if [ "$MODE" = tproxy ]; then
  # Only IPv4 in the pilot. Do not send IPv6 clients into this prototype.
  # Resolve own link name from default route; reject unexpected characters.
  IFACE=${XGW_IFACE:-$(ip -4 route show default | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')}
  case "$IFACE" in
    ""|*[!a-zA-Z0-9_.:-]*) echo "Cannot determine safe veth interface name" >&2; exit 65;;
  esac
  ip link show dev "$IFACE" >/dev/null
  MARK=0x166
  TABLE=166
  PREF=10666

  # No global flushes. The table and priority are reserved in this isolated netns.
  if ip rule show | grep -q "^$PREF:"; then
    ip rule del pref "$PREF" fwmark "$MARK/0xffffffff" lookup "$TABLE"
  fi
  ip rule add pref "$PREF" fwmark "$MARK/0xffffffff" lookup "$TABLE"
  ip route replace local 0.0.0.0/0 dev lo table "$TABLE"

  # Scope rules to our table, not a system-wide ruleset. Validate before load.
  # The pilot has an explicit local-address exclusion at RouterOS as well.
  RULES=$(mktemp)
  trap 'rm -f "$RULES"' EXIT HUP INT TERM
  if nft list table ip xgw_pilot >/dev/null 2>&1; then
    echo "delete table ip xgw_pilot" >"$RULES"
  fi
  cat >>"$RULES" <<NFT
table ip xgw_pilot {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname != "$IFACE" return
    fib daddr type local return
    # Routable private IPv4 must reach Xray if not bypassed on RouterOS.
    # Only non-forwardable/special destinations are excluded here.
    ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return
    meta l4proto tcp tproxy to :12345 meta mark set $MARK accept
    meta l4proto udp tproxy to :12345 meta mark set $MARK accept
  }
  chain input {
    type filter hook input priority filter; policy accept;
    iifname != "lo" tcp dport 1080 drop
    iifname != "lo" udp dport 1080 drop
    iifname != "lo" meta mark != $MARK tcp dport 12345 drop
    iifname != "lo" meta mark != $MARK udp dport 12345 drop
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
NFT
  nft -c -f "$RULES"
  nft -f "$RULES"
  # Optional accounting failure must never affect TProxy.
  /usr/local/bin/xgw-traffic-setup "$IFACE" || true
  rm -f "$RULES"
  trap - EXIT HUP INT TERM
fi

echo "XGW: starting Xray (mode=$MODE)."
exec xgw-geo run
