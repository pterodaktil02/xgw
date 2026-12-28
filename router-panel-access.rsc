{
  # Edit these values before pasting into Terminal. Use a free router TCP port.
  :local xgwLAN "bridge"
  :local xgwBridge "bridge-xgw"
  :local xgwRouterIP "192.168.88.1"
  :local xgwContainerIP "172.31.255.2"
  :local xgwRouterPort 9443
  :local xgwContainerPort 8443
  :local xgwAllowed "" # Required: one trusted private IPv4 CIDR
  :onerror xgwError in={
    :if ([:len $xgwAllowed] = 0) do={ :error "XGW: set allowed management CIDR" }
    :local xgwInput [/ip firewall filter find where comment="XGW-PILOT inbound drop" and chain=forward and action=drop and out-interface=$xgwBridge]
    :local xgwOutput [/ip firewall filter find where comment="XGW-PILOT forward drop" and chain=forward and action=drop and in-interface=$xgwBridge]
    :if (([:len $xgwInput] != 1) || ([:len $xgwOutput] != 1)) do={ :error "XGW: expected base firewall drops" }
    :if ([:len [/ip service find where port=$xgwRouterPort and disabled=no]] > 0) do={ :error "XGW: router service uses this port" }
    :if (([:len [/ip firewall mangle find where comment="XGW-PANEL management PBR bypass"]] + [:len [/ip firewall nat find where comment="XGW-PANEL LAN HTTPS"]] + [:len [/ip firewall filter find where comment="XGW-PANEL management inbound" or comment="XGW-PANEL management return"]]) > 0) do={ :error "XGW: panel access rules already exist; inspect before changing" }
    :local xgwM [/ip firewall mangle find where chain=prerouting]
    :if ([:len $xgwM] > 0) do={
      /ip firewall mangle add chain=prerouting action=accept in-interface=$xgwLAN src-address=$xgwAllowed dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwRouterPort comment="XGW-PANEL management PBR bypass" place-before=[:pick $xgwM 0]
    } else={
      /ip firewall mangle add chain=prerouting action=accept in-interface=$xgwLAN src-address=$xgwAllowed dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwRouterPort comment="XGW-PANEL management PBR bypass"
    }
    /ip firewall filter add chain=forward action=accept in-interface=$xgwLAN out-interface=$xgwBridge src-address=$xgwAllowed dst-address=$xgwContainerIP protocol=tcp dst-port=$xgwContainerPort connection-state=new,established,related connection-nat-state=dstnat comment="XGW-PANEL management inbound" place-before=$xgwInput
    /ip firewall filter add chain=forward action=accept in-interface=$xgwBridge out-interface=$xgwLAN src-address=$xgwContainerIP dst-address=$xgwAllowed protocol=tcp src-port=$xgwContainerPort connection-state=established,related connection-nat-state=dstnat comment="XGW-PANEL management return" place-before=$xgwOutput
    :local xgwN [/ip firewall nat find where chain=dstnat]
    :if ([:len $xgwN] > 0) do={
      /ip firewall nat add chain=dstnat action=dst-nat in-interface=$xgwLAN src-address=$xgwAllowed dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwRouterPort to-addresses=$xgwContainerIP to-ports=$xgwContainerPort comment="XGW-PANEL LAN HTTPS" place-before=[:pick $xgwN 0]
    } else={
      /ip firewall nat add chain=dstnat action=dst-nat in-interface=$xgwLAN src-address=$xgwAllowed dst-address=$xgwRouterIP protocol=tcp dst-port=$xgwRouterPort to-addresses=$xgwContainerIP to-ports=$xgwContainerPort comment="XGW-PANEL LAN HTTPS"
    }
    :put ("XGW-PANEL|https://" . $xgwRouterIP . ":" . $xgwRouterPort . "/")
    :put "XGW-PANEL-OK"
  } do={ :put ("XGW-PANEL-ERROR|" . $xgwError) }
  :put "XGW-PANEL-END"
}
