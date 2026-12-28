# XGW 0.8.1 - clean install; RouterOS 7.25+, ARM64, existing LAN and WAN.
# Edit the deployment settings below. Copy this script and the matching TAR to USB.
{
  :local xgwUSB "usb1-fs"
  :local xgwLAN "bridge"
  :local xgwRouterIP "192.168.88.1"
  :local xgwAllow ""
  # xgwAllow: e.g. "192.168.88.26/32,192.168.88.64/26" - explicit trusted IPv4 only.
  :local xgwWAN "WAN"
  :local xgwPort 9443
  :local xgwBase ($xgwUSB . "/xgw-pilot")
  :local xgwTar ""
  :local xgwSuffix "/xgw-pilot-0.8.1-arm64.tar"
  :local xgwRoot ($xgwBase . "/root-v081")
  :onerror xgwError in={
    :if ([/system resource get architecture-name] != "arm64") do={ :error "ARM64 required" }
    :if ([/system device-mode get container] != true) do={ :error "Enable container device-mode with physical confirmation first" }
    :if ([:len $xgwAllow] = 0) do={ :error "Edit xgwAllow before installing" }
    :if (!($xgwLAN~"^[A-Za-z0-9][A-Za-z0-9_.-]*\$")) do={ :error "Invalid LAN interface name" }
    :local xgwIP [:toip $xgwRouterIP]
    :if ([:typeof $xgwIP] != "ip") do={ :error "Invalid router IPv4" }
    :local xgwLocal false
    :foreach a in=[/ip address find where interface=$xgwLAN and disabled=no] do={
      :local n [:tostr [/ip address get $a address]]
      :if ([:pick $n 0 [:find $n "/"]] = $xgwRouterIP) do={ :set xgwLocal true }
    }
    :if (!$xgwLocal) do={ :error "Router IP must belong to selected LAN" }
    :if (([:len [/interface list find where name=$xgwWAN]] != 1) || ([:len [/interface list member find where list=$xgwWAN and interface=$xgwLAN]] > 0)) do={ :error "Check WAN interface list" }
    :if ([:len [/ip firewall filter find where action=fasttrack-connection and disabled=no]] > 0) do={ :error "Disable FastTrack or exclude XGW flows before installation" }
    :if ([:len [/ip service find where port=$xgwPort and disabled=no]] > 0) do={ :error "Panel port is already in use" }
    :local xgwMatches 0
    :foreach f in=[/file find] do={
      :local n [:tostr [/file get $f name]]
      :if ([:pick $n 0 ([:len $xgwUSB] + 1)] = ($xgwUSB . "/")) do={
        :if ([:len $n] >= [:len $xgwSuffix]) do={
          :if ([:pick $n ([:len $n] - [:len $xgwSuffix]) [:len $n]] = $xgwSuffix) do={
            :set xgwTar $n
            :set xgwMatches ($xgwMatches + 1)
          }
        }
      }
    }
    :if ($xgwMatches != 1) do={ :error "Expected exactly one matching ARM64 TAR on selected USB" }
    :if ([:len [/file find where name=$xgwBase]] > 0) do={ :error "XGW directory exists; use update.rsc or inspect old installation" }
    :if (([:len [/container find where name~"^xgw-"]] + [:len [/interface find where name="bridge-xgw" or name="veth-xgw"]] + [:len [/container mounts find where list="XGW"]] + [:len [/container envs find where list="XGW"]] + [:len [/routing table find where name="to-xgw"]] + [:len [/ip firewall filter find where comment~"^XGW"]] + [:len [/ip firewall mangle find where comment~"^XGW" or chain="xgw-test"]] + [:len [/ip firewall nat find where comment~"^XGW"]] + [:len [/ip firewall address-list find where list="XGW-MGMT"]] + [:len [/system scheduler find where name~"^XGW"]] + [:len [/system script find where name~"^XGW"]]) > 0) do={ :error "Existing or partial XGW installation; inspect first" }
    :foreach a in=[/ip address find] do={
      :local net [/ip address get $a address]
      :local addr [/ip address get $a network]
      :if ((172.31.255.1 in $net) || (172.31.255.2 in $net) || ($addr in 172.31.255.0/30)) do={ :error "Reserved container network overlaps an existing address" }
    }
    :local xgwNets [:toarray $xgwAllow]
    :if (([:len $xgwNets] < 1) || ([:len $xgwNets] > 64)) do={ :error "Set 1..64 trusted IPv4 CIDRs" }
    :foreach net in=$xgwNets do={
      :local slash [:find $net "/"]
      :if ([:typeof $slash] = "nil") do={ :error "Use explicit CIDR suffix" }
      :local ip [:toip [:pick $net 0 $slash]]
      :local bits [:tonum [:pick $net ($slash + 1) [:len $net]]]
      :if (([:typeof $ip] != "ip") || ([:typeof $bits] != "num") || ($bits > 32)) do={ :error "Invalid management CIDR" }
      :if (!( (($ip in 10.0.0.0/8) && ($bits >= 8)) || (($ip in 172.16.0.0/12) && ($bits >= 12)) || (($ip in 192.168.0.0/16) && ($bits >= 16)) )) do={ :error "Management CIDRs must be private" }
    }
    :put "XGW: preflight passed; installing isolated container network"
    /file add name=$xgwBase type=directory
    /file add name=($xgwBase . "/config") type=directory
    /file add name=($xgwBase . "/state") type=directory
    :local xgwConfig ($xgwBase . "/config/config.json")
    /file add name=$xgwConfig type=file
    /file set [find where name=$xgwConfig] contents="{\"log\":{\"loglevel\":\"warning\",\"access\":\"none\"},\"inbounds\":[{\"tag\":\"probe-socks\",\"listen\":\"127.0.0.1\",\"port\":1080,\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":false}},{\"tag\":\"lan-tproxy\",\"listen\":\"0.0.0.0\",\"port\":12345,\"protocol\":\"tunnel\",\"settings\":{\"allowedNetwork\":\"tcp,udp\",\"followRedirect\":true},\"streamSettings\":{\"sockopt\":{\"tproxy\":\"tproxy\"}}}],\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"blackhole\"}]}"
    :local xgwSettings ($xgwBase . "/config/router-settings.json")
    /file add name=$xgwSettings type=file
    /file set [find where name=$xgwSettings] contents=("{\"lan_interface\":\"" . $xgwLAN . "\",\"container_bridge\":\"bridge-xgw\",\"container_name\":\"xgw-pilot\"}")
    /interface bridge add name=bridge-xgw comment="XGW-PILOT container bridge"
    /ip address add address=172.31.255.1/30 interface=bridge-xgw comment="XGW-PILOT gateway"
    /interface veth add name=veth-xgw address=172.31.255.2/30 gateway=172.31.255.1
    /interface bridge port add bridge=bridge-xgw interface=veth-xgw
    :foreach net in=$xgwNets do={ /ip firewall address-list add list=XGW-MGMT address=$net comment="XGW-PANEL admin" }
    :local oldF [/ip firewall filter find]
    :local oldM [/ip firewall mangle find]
    :local oldN [/ip firewall nat find]
    /ip firewall filter add chain=input action=drop in-interface=bridge-xgw comment="XGW-PILOT input drop"
    /ip firewall filter add chain=forward action=accept connection-state=new,established,related src-address=172.31.255.2 in-interface=bridge-xgw out-interface-list=$xgwWAN comment="XGW-PILOT WAN allow"
    /ip firewall filter add chain=forward action=accept connection-state=established,related dst-address=172.31.255.2 in-interface-list=$xgwWAN out-interface=bridge-xgw comment="XGW-PILOT WAN return"
    /ip firewall filter add chain=forward action=accept connection-state=established,related connection-nat-state=dstnat protocol=tcp src-port=8443 src-address=172.31.255.2 dst-address-list=XGW-MGMT in-interface=bridge-xgw out-interface=$xgwLAN comment="XGW-PANEL management return"
    /ip firewall filter add chain=forward action=drop in-interface=bridge-xgw comment="XGW-PILOT forward drop"
    /ip firewall filter add chain=forward action=accept connection-state=new,established,related connection-nat-state=dstnat protocol=tcp dst-port=8443 dst-address=172.31.255.2 src-address-list=XGW-MGMT in-interface=$xgwLAN out-interface=bridge-xgw comment="XGW-PANEL management inbound"
    /ip firewall filter add chain=forward action=drop out-interface=bridge-xgw comment="XGW-PILOT inbound drop"
    /ip firewall mangle add chain=prerouting action=accept in-interface=bridge-xgw comment="XGW-PILOT bypass PBR"
    /ip firewall mangle add chain=prerouting action=accept in-interface=$xgwLAN dst-address=172.31.255.2 comment="XGW-PILOT panel bypass PBR"
    /ip firewall mangle add chain=prerouting action=accept in-interface=$xgwLAN src-address-list=XGW-MGMT dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwPort comment="XGW-PANEL management PBR bypass"
    /ip firewall nat add chain=dstnat action=dst-nat in-interface=$xgwLAN src-address-list=XGW-MGMT dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwPort to-addresses=172.31.255.2 to-ports=8443 comment="XGW-PANEL LAN HTTPS"
    /ip firewall nat add chain=srcnat action=masquerade src-address=172.31.255.2 out-interface-list=$xgwWAN comment="XGW-PILOT WAN NAT"
    :if ([:len $oldF] > 0) do={ :foreach r in=[/ip firewall filter find where comment~"^XGW"] do={ /ip firewall filter move $r [:pick $oldF 0] } }
    :if ([:len $oldM] > 0) do={ :foreach r in=[/ip firewall mangle find where comment~"^XGW"] do={ /ip firewall mangle move $r [:pick $oldM 0] } }
    :if ([:len $oldN] > 0) do={ :foreach r in=[/ip firewall nat find where comment~"^XGW"] do={ /ip firewall nat move $r [:pick $oldN 0] } }
    /container mounts add list=XGW src=($xgwBase . "/config") dst=/config mode=ro
    /container mounts add list=XGW src=($xgwBase . "/state") dst=/state mode=rw
    /container envs add list=XGW key=XGW_MODE value=tproxy
    /container envs add list=XGW key=XGW_CONFIG value=/config/config.json
    /container envs add list=XGW key=XGW_WEB_BIND value=0.0.0.0
    /container envs add list=XGW key=XGW_WEB_PORT value=8443
    /container envs add list=XGW key=XGW_WEB_ALLOW value=$xgwAllow
    /container envs add list=XGW key=XGW_WEB_CERT_IP value=$xgwRouterIP
    /container envs add list=XGW key=XGW_INSTALL_BOOTSTRAP value=yes
    /container add name=xgw-pilot file=$xgwTar interface=veth-xgw root-dir=$xgwRoot mountlists=XGW envlists=XGW dns=1.1.1.1,9.9.9.9 logging=yes start-on-boot=no restart-policy=no
    :local ct [/container find where name="xgw-pilot"]
    :local wait 0
    :while (($wait < 180) && ([/container get $ct stopped] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $ct stopped] != true) do={ :error "Extraction timeout; inspect /container print" }
    /container start $ct
    :local handoff ($xgwBase . "/state/web/install-password.txt")
    :set wait 0
    :while (($wait < 90) && ([:len [/file find where name=$handoff]] != 1)) do={ :delay 2s; :set wait ($wait + 1) }
    :local h [/file find where name=$handoff]
    :if ([:len $h] != 1) do={ :error "Password handoff not ready; use container shell: xgw-web password" }
    :local secret [/file get $h contents]
    :if ([:len $secret] < 24) do={ :error "Incomplete password handoff; use container shell" }
    /file remove $h
    /container envs remove [find where list=XGW and key="XGW_INSTALL_BOOTSTRAP"]
    /container set $ct start-on-boot=yes
    :put ("XGW PANEL: https://" . $xgwRouterIP . ":" . $xgwPort . "/")
    :put ("XGW INITIAL PASSWORD (keep private): " . $secret)
    :put "XGW: sign in, follow the wizard; LAN diversion has NOT been enabled"
    :put "XGW-INSTALL-OK"
  } do={ :put ("XGW-INSTALL-ERROR|" . $xgwError); :put "Inspect partial installation. Do not retry blindly." }
}
