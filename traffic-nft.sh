#!/bin/sh
# Optional scoped accounting in container namespace.
set -eu
IFACE=$1
MARK=0x166
case "$IFACE" in ""|*[!a-zA-Z0-9_.:-]*) exit 65;; esac
RULES=$(mktemp)
trap 'rm -f "$RULES"' EXIT HUP INT TERM
  : >"$RULES"
  if nft list table ip xgw_traffic >/dev/null 2>&1; then
    echo "delete table ip xgw_traffic" >"$RULES"
  fi
  cat >>"$RULES" <<NFT
table ip xgw_traffic {
  set client_up { type ipv4_addr; flags dynamic; size 1024; }
  set client_down { type ipv4_addr; flags dynamic; size 1024; }
  chain ingress {
    type filter hook prerouting priority -149; policy accept;
    iifname "$IFACE" meta mark $MARK ct direction original ct mark set 0x584757
    iifname "$IFACE" meta mark $MARK ct direction original add @client_up { ip saddr counter }
  }
  chain egress {
    type filter hook output priority filter; policy accept;
    oifname "$IFACE" ct mark 0x584757 ct direction reply add @client_down { ip daddr counter }
  }
}
NFT
  if nft -c -f "$RULES" && nft -f "$RULES"; then
    echo "XGW: client accounting enabled"
  else
    nft delete table ip xgw_traffic 2>/dev/null || true
    echo "XGW: optional client accounting unavailable" >&2
    exit 1
  fi
