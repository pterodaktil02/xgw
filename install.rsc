# XGW 0.9.3 - clean install; RouterOS 7.25+, ARM64, existing LAN and WAN.
# Automatic discovery; use a matching offline TAR beside install.rsc or pull the versioned GHCR image.
{
  # Empty settings enable automatic discovery.
  # Manual overrides are available for custom configurations.
  :local xgwUSB ""
  :local xgwSource "auto"
  :local xgwRepository "pterodaktil02/xgw"
  :local xgwVersion "0.9.3"
  # One-shot release pin, supplied by the SHA-512 verified Terminal command.
  :global xgwReleasePin
  :local xgwPin ""
  :if ([:typeof $xgwReleasePin] = "str") do={ :set xgwPin $xgwReleasePin }
  :set xgwReleasePin ""
  :local xgwDigest ""
  :local xgwImageID ""
  :local xgwLAN ""
  :local xgwRouterIP ""
  :local xgwAllow ""
  :local xgwWAN ""
  :local xgwPort 0
  :local xgwCheckOnly false
  :local xgwTar ""
  :local xgwSuffix ("/xgw-" . $xgwVersion . "-arm64.tar")

  :onerror xgwError in={
    :if ([/system resource get architecture-name] != "arm64") do={ :error "ARM64 required" }
    :if ([/system device-mode get container] != true) do={ :error "Container device-mode required" }

    :if (($xgwSource != "auto") && ($xgwSource != "usb") && ($xgwSource != "registry")) do={ :error "Use auto, usb or registry" }
    :if (!($xgwVersion~"^[0-9]+[.][0-9]+[.][0-9]+\$")) do={ :error "Set an explicit release version" }
    :if (!($xgwRepository~"^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*\$")) do={ :error "Invalid GitHub owner/repository" }
    :if ([:len $xgwPin] > 0) do={
      :local prefix ($xgwVersion . "@")
      :local n [:len $prefix]
      :if (([:len $xgwPin] != ($n + 136)) || ([:pick $xgwPin 0 $n] != $prefix)) do={ :error "Release pin version or length mismatch" }
      :set xgwDigest [:pick $xgwPin $n ($n + 71)]
      :set xgwImageID [:pick $xgwPin ($n + 72) [:len $xgwPin]]
      :if (([:pick $xgwPin ($n + 71) ($n + 72)] != "@") || (!($xgwDigest~"^sha256:[0-9a-f]+\$")) || (!($xgwImageID~"^[0-9a-f]+\$"))) do={ :error "Invalid release image pin" }
    }

    # Discover writable storage independently of the offline TAR.
    :local xgwDiskCount 0
    :local xgwDisk ""
    :local xgwMatches 0
    :local xgwTarDisk ""
    :foreach d in=[/disk find where fs=ext4 and mount-read-only=no] do={
      :local mountName [:tostr [/disk get $d mount-point]]
      :if (([:len $mountName] > 0) && (($xgwUSB = "") || ($xgwUSB = $mountName))) do={
        :if ([:len [/file find where name=$mountName and type="disk"]] = 1) do={
          :set xgwDisk $mountName
          :set xgwDiskCount ($xgwDiskCount + 1)
          :put ("XGW-DISK-CANDIDATE|" . $mountName)
          :if ($xgwSource != "registry") do={
            :foreach f in=[/file find] do={
              :local n [:tostr [/file get $f name]]
              :if ([:pick $n 0 ([:len $mountName] + 1)] = ($mountName . "/")) do={
                :if ([:len $n] >= [:len $xgwSuffix]) do={
                  :if ([:pick $n ([:len $n] - [:len $xgwSuffix]) [:len $n]] = $xgwSuffix) do={
                    :local folder [:pick $n 0 ([:len $n] - [:len $xgwSuffix])]
                    :local installer ($folder . "/install.rsc")
                    :if ([:len [/file find where name=$installer]] = 1) do={
                      :set xgwTar $n
                      :set xgwTarDisk $mountName
                      :set xgwMatches ($xgwMatches + 1)
                      :put ("XGW-TAR-CANDIDATE|" . $n)
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    :if (($xgwMatches > 1) || (($xgwSource = "usb") && ($xgwMatches != 1))) do={ :error "Expected exactly one matching ARM64 TAR beside install.rsc on mounted ext4 storage" }
    :if ($xgwMatches = 1) do={
      :set xgwSource "usb"
      :set xgwUSB $xgwTarDisk
    } else={
      :if ($xgwDiskCount != 1) do={ :error "Expected exactly one writable mounted ext4 disk; set xgwUSB manually" }
      :set xgwSource "registry"
      :set xgwUSB $xgwDisk
    }
    :if (($xgwSource = "registry") && ($xgwDigest = "")) do={ :error "Registry image requires the verified release command; use release notes or verified offline TAR" }
    :local xgwImage ("ghcr.io/" . $xgwRepository . ":" . $xgwVersion . "@" . $xgwDigest)
    :local xgwBase ($xgwUSB . "/xgw")
    :local xgwRoot ($xgwBase . "/root-v" . $xgwVersion)

    # Discover WAN role from existing interface lists.
    :if ($xgwWAN = "") do={ :set xgwWAN "WAN" }
    :local wanList [/interface list find where name=$xgwWAN]
    :if ([:len $wanList] != 1) do={ :error "WAN list not found; set xgwWAN manually" }
    :if (([:len [:tostr [/interface list get $wanList include]]] > 0) || ([:len [:tostr [/interface list get $wanList exclude]]] > 0)) do={ :error "WAN must be a flat interface list" }
    :if ([:len [/interface list member find where list=$xgwWAN]] = 0) do={ :error "WAN list is empty" }

    # Use LAN role rather than bridge name.
    :if ($xgwLAN = "") do={
      :local lanList [/interface list find where name="LAN"]
      :if ([:len $lanList] != 1) do={ :error "LAN list not found; set xgwLAN manually" }
      :if (([:len [:tostr [/interface list get $lanList include]]] > 0) || ([:len [:tostr [/interface list get $lanList exclude]]] > 0)) do={ :error "Complex LAN list; set xgwLAN manually" }
    }

    :local candidateCount 0
    :local selectedLAN ""
    :local selectedIP ""
    :local selectedNetwork ""

    :foreach a in=[/ip address find where disabled=no and invalid=no and dynamic=no] do={
      :local iface [:tostr [/ip address get $a interface]]
      :local eligible false

      :if ($xgwLAN = "") do={
        :if ([:len [/interface list member find where list="LAN" and interface=$iface]] > 0) do={ :set eligible true }
      } else={
        :if ($iface = $xgwLAN) do={ :set eligible true }
      }

      :if ([:len [/interface list member find where list=$xgwWAN and interface=$iface]] > 0) do={ :set eligible false }

      :if ($eligible = true) do={
        :local addr [:tostr [/ip address get $a address]]
        :local slash [:find $addr "/"]
        :local ipText [:pick $addr 0 $slash]
        :local ip [:toip $ipText]
        :local bits [:pick $addr ($slash + 1) [:len $addr]]

        :if (($ip in 10.0.0.0/8) || ($ip in 172.16.0.0/12) || ($ip in 192.168.0.0/16)) do={
          :if (($xgwRouterIP = "") || ($xgwRouterIP = $ipText)) do={
            :set selectedLAN $iface
            :set selectedIP $ipText
            :set selectedNetwork ([:tostr [/ip address get $a network]] . "/" . $bits)
            :set candidateCount ($candidateCount + 1)
            :put ("XGW-LAN-CANDIDATE|" . $iface . "|" . $addr)
          }
        }
      }
    }

    :if ($candidateCount != 1) do={ :error "Ambiguous or missing LAN IPv4; set xgwLAN and xgwRouterIP manually" }
    :set xgwLAN $selectedLAN
    :set xgwRouterIP $selectedIP

    :if ($xgwAllow = "") do={ :set xgwAllow $selectedNetwork }
    :if (!($xgwLAN~"^[A-Za-z0-9][A-Za-z0-9_.-]*\$")) do={ :error "Invalid LAN interface name" }

    # Select HTTPS port, excluding enabled IP services
    # and explicitly occupied TCP destination-NAT ports.
    :local portFirst 9443
    :local portLast 9453

    :if ($xgwPort != 0) do={
      :set portFirst $xgwPort
      :set portLast $xgwPort
    }

    :if (($portFirst < 1) || ($portLast > 65535)) do={ :error "Invalid panel port" }

    :local selectedPort 0
    :for candidatePort from=$portFirst to=$portLast do={
      :if ($selectedPort = 0) do={
        :local used false

        :if ([:len [/ip service find where port=$candidatePort and disabled=no]] > 0) do={ :set used true }

        :foreach r in=[/ip firewall nat find where chain=dstnat and protocol=tcp and disabled=no] do={
          :local ranges [:toarray [:tostr [/ip firewall nat get $r dst-port]]]

          :foreach range in=$ranges do={
            :local dash [:find $range "-"]
            :local lo [:tonum $range]
            :local hi $lo

            :if ([:typeof $dash] = "num") do={
              :set lo [:tonum [:pick $range 0 $dash]]
              :set hi [:tonum [:pick $range ($dash + 1) [:len $range]]]
            }

            :if (([:typeof $lo] = "num") && ([:typeof $hi] = "num")) do={
              :if (($candidatePort >= $lo) && ($candidatePort <= $hi)) do={ :set used true }
            }
          }
        }

        :if ($used = false) do={ :set selectedPort $candidatePort }
      }
    }

    :if ($selectedPort = 0) do={ :error "No available panel port" }
    :set xgwPort $selectedPort

    :if ([:len [/ip firewall filter find where action=fasttrack-connection and disabled=no]] > 0) do={ :error "Disable FastTrack or exclude XGW flows before installation" }
    :if ([:len [/file find where name=$xgwBase]] > 0) do={ :error "XGW directory exists; use update.rsc or inspect old installation" }
    :if (([:len [/container find where name="xgw" or name~"^xgw-"]] + [:len [/interface find where name="bridge-xgw" or name="veth-xgw"]] + [:len [/container mounts find where list="XGW"]] + [:len [/container envs find where list="XGW"]] + [:len [/routing table find where name="to-xgw"]] + [:len [/ip firewall filter find where comment~"^XGW"]] + [:len [/ip firewall mangle find where comment~"^XGW" or chain="xgw-lan"]] + [:len [/ip firewall nat find where comment~"^XGW"]] + [:len [/ip firewall address-list find where list="XGW-MGMT"]] + [:len [/system scheduler find where name~"^XGW"]] + [:len [/system script find where name~"^XGW"]]) > 0) do={ :error "Existing or partial XGW installation; inspect first" }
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
    :put ("XGW: LAN = " . $xgwLAN)
    :put ("XGW: Router IP = " . $xgwRouterIP)
    :put ("XGW: Management = " . $xgwAllow)
    :put ("XGW-USB|" . $xgwUSB)
    :put ("XGW-INSTALL-SOURCE|" . $xgwSource)
    :if ($xgwSource = "usb") do={ :put ("XGW-TAR|" . $xgwTar) } else={ :put ("XGW-INSTALL-IMAGE|" . $xgwImage) }
    :put ("XGW-LAN|" . $xgwLAN)
    :put ("XGW-IP|" . $xgwRouterIP)
    :put ("XGW-ALLOW|" . $xgwAllow)
    :put ("XGW-WAN|" . $xgwWAN)
    :put ("XGW-PORT|" . $xgwPort)
    :put "XGW-PREFLIGHT-OK"

    :if ($xgwCheckOnly = true) do={ :return true }

    :put "XGW: preflight passed; installing isolated container network"
    /file add name=$xgwBase type=directory
    /file add name=($xgwBase . "/config") type=directory
    /file add name=($xgwBase . "/state") type=directory
    :local xgwConfig ($xgwBase . "/config/config.json")
    /file add name=$xgwConfig type=file
    /file set [find where name=$xgwConfig] contents="{\"log\":{\"loglevel\":\"warning\",\"access\":\"none\"},\"inbounds\":[{\"tag\":\"probe-socks\",\"listen\":\"127.0.0.1\",\"port\":1080,\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":false}},{\"tag\":\"lan-tproxy\",\"listen\":\"0.0.0.0\",\"port\":12345,\"protocol\":\"tunnel\",\"settings\":{\"allowedNetwork\":\"tcp,udp\",\"followRedirect\":true},\"streamSettings\":{\"sockopt\":{\"tproxy\":\"tproxy\"}}}],\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"blackhole\"}]}"
    :local xgwSettings ($xgwBase . "/config/router-settings.json")
    /file add name=$xgwSettings type=file
    /file set [find where name=$xgwSettings] contents=("{\"lan_interface\":\"" . $xgwLAN . "\",\"container_bridge\":\"bridge-xgw\",\"container_name\":\"xgw\"}")
    /interface bridge add name=bridge-xgw comment="XGW container bridge"
    /ip address add address=172.31.255.1/30 interface=bridge-xgw comment="XGW gateway"
    /interface veth add name=veth-xgw address=172.31.255.2/30 gateway=172.31.255.1
    /interface bridge port add bridge=bridge-xgw interface=veth-xgw
    :foreach net in=$xgwNets do={ /ip firewall address-list add list=XGW-MGMT address=$net comment="XGW-PANEL admin" }
    :local xgwNotWAN ("!" . $xgwWAN)
    :local oldF [/ip firewall filter find]
    :local oldM [/ip firewall mangle find]
    :local oldN [/ip firewall nat find]
    /ip firewall filter add chain=input action=drop in-interface=bridge-xgw comment="XGW input drop"
    /ip firewall filter add chain=forward action=drop in-interface-list=$xgwWAN out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop"
    /ip firewall filter add chain=forward action=accept connection-state=new,established,related src-address=172.31.255.2 in-interface=bridge-xgw out-interface-list=$xgwWAN comment="XGW WAN allow"
    /ip firewall filter add chain=forward action=accept connection-state=established,related dst-address=172.31.255.2 in-interface-list=$xgwWAN out-interface=bridge-xgw comment="XGW WAN return"
    /ip firewall filter add chain=forward action=accept connection-state=established,related connection-nat-state=dstnat protocol=tcp src-port=8443 src-address=172.31.255.2 dst-address-list=XGW-MGMT in-interface=bridge-xgw out-interface-list=$xgwNotWAN comment="XGW-PANEL management return"
    /ip firewall filter add chain=forward action=drop in-interface=bridge-xgw comment="XGW forward drop"
    /ip firewall filter add chain=forward action=accept connection-state=new,established,related connection-nat-state=dstnat protocol=tcp dst-port=8443 dst-address=172.31.255.2 src-address-list=XGW-MGMT in-interface-list=$xgwNotWAN out-interface=bridge-xgw comment="XGW-PANEL management inbound"
    /ip firewall filter add chain=forward action=drop out-interface=bridge-xgw comment="XGW inbound drop"
    /ip firewall mangle add chain=prerouting action=accept in-interface=bridge-xgw comment="XGW bypass PBR"
    /ip firewall mangle add chain=prerouting action=accept in-interface=$xgwLAN dst-address=172.31.255.2 comment="XGW panel bypass PBR"
    /ip firewall mangle add chain=prerouting action=accept in-interface-list=$xgwNotWAN src-address-list=XGW-MGMT dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwPort comment="XGW-PANEL management PBR bypass"
    /ip firewall nat add chain=dstnat action=dst-nat in-interface-list=$xgwNotWAN src-address-list=XGW-MGMT dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwPort to-addresses=172.31.255.2 to-ports=8443 comment="XGW-PANEL LAN HTTPS"
    /ip firewall nat add chain=srcnat action=masquerade src-address=172.31.255.2 out-interface-list=$xgwWAN comment="XGW WAN NAT"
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
    :if ($xgwSource = "registry") do={
      :put ("XGW: downloading " . $xgwImage)
      /container add name=xgw remote-image=$xgwImage check-certificate=yes interface=veth-xgw root-dir=$xgwRoot mountlists=XGW envlists=XGW dns=1.1.1.1,9.9.9.9 logging=yes start-on-boot=no restart-policy=no
    } else={
      /container add name=xgw file=$xgwTar interface=veth-xgw root-dir=$xgwRoot mountlists=XGW envlists=XGW dns=1.1.1.1,9.9.9.9 logging=yes start-on-boot=no restart-policy=no
    }
    :local ct [/container find where name="xgw"]
    :if ([:len $ct] != 1) do={ :error "XGW container was not created" }
    :local wait 0
    :while (($wait < 180) && ([/container get $ct stopped] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $ct stopped] != true) do={ :error "Extraction timeout; inspect /container print" }
    :local tag [:tostr [/container get $ct tag]]
    :if (($tag != $xgwVersion) && ([:pick $tag ([:len $tag] - [:len $xgwVersion] - 1) [:len $tag]] != (":" . $xgwVersion))) do={ :error "Unexpected image tag; container not started" }
    :if (([:tostr [/container get $ct os]] != "linux") || ([:tostr [/container get $ct arch]] != "arm64")) do={ :error "Unexpected image platform" }
    :if ($xgwSource = "registry") do={
      :local expectedTag ("ghcr.io/" . $xgwRepository . "@" . $xgwDigest . ":" . $xgwVersion)
      :if ($tag != $expectedTag) do={ :error "Unexpected image digest tag" }
    }
    :if ($xgwImageID != "") do={
      :if ([:tostr [/container get $ct image-id]] != $xgwImageID) do={ :error "Unexpected image config ID" }
      :put "XGW-IMAGE-ID-OK"
    } else={
      :put "XGW: offline TAR; verify SHA512SUMS on trusted computer before import"
    }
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
