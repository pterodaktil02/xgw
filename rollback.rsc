# XGW manual rollback. Restore a compatible state backup first if necessary.
# Select the previous container created by the update TO the current version.
{
  :local current [/container find where name="xgw"]
  :local previous ""
  :local failedName ""
  :local boot false
  :local switching false
  :local previousName ""
  :onerror rollbackError in={
    :if ([:len $current] != 1) do={ :error "Expected one active XGW container" }
    :local tag [:tostr [/container get $current tag]]
    :local colon [:find $tag ":"]
    # RouterOS reports pinned images as repo@sha256:digest:version.
    :while ([:typeof $colon] = "num") do={
      :set tag [:pick $tag ($colon + 1) [:len $tag]]
      :set colon [:find $tag ":"]
    }
    :if (!($tag~"^[0-9]+[.][0-9]+[.][0-9]+\$")) do={ :error "Unknown active version" }
    :set previousName ("xgw-prev-v" . $tag)
    :set previous [/container find where name=$previousName]
    :set failedName ("xgw-failed-v" . $tag)
    :if (([:len $previous] != 1) || ([:len [/container find where name=$failedName]] > 0)) do={ :error "Expected unique previous container and free rollback name" }
    :if ([/container get $previous stopped] != true) do={ :error "Previous container must be stopped" }
    :if ([/container get $previous start-on-boot] != false) do={ :error "Previous container autostart must be disabled" }
    :if ([/container get $previous envlists] != [/container get $current envlists]) do={ :error "Environment list mismatch" }
    :if ([/container get $current running] != true) do={ :error "Current container must be running" }
    :if ([/container get $previous interface] != [/container get $current interface]) do={ :error "Container interface mismatch" }
    :if ([/container get $previous mountlists] != [/container get $current mountlists]) do={ :error "Mount list mismatch" }
    :local report ""
    :foreach ml in=[:toarray [:tostr [/container get $current mountlists]]] do={
      :foreach m in=[/container mounts find where list=$ml and dst="/state"] do={
        :local src [:tostr [/container mounts get $m src]]
        :if ([:pick $src 0 1] = "/") do={ :set src [:pick $src 1 [:len $src]] }
        :set report ($src . "/web/router-observed.json")
      }
    }
    :if ([:len $report] = 0) do={ :error "State mount missing" }
    :local gate [/ip firewall mangle find where comment="XGW-LAN gate" and chain=prerouting and action=jump and jump-target=xgw-lan]
    :if (([:len $gate] > 1) || ([:len [/ip firewall mangle find where comment="XGW-LAN gate" or jump-target="xgw-lan"]] != [:len $gate])) do={ :error "Ambiguous XGW gate" }
    :if ([:len $gate] = 1) do={ /ip firewall mangle disable $gate }
    :local xgwClean false
    :local xgwPending [:toarray ""]
    :for xgwTry from=1 to=10 do={
      :if (!$xgwClean) do={
        :onerror xgwCleanError in={
          :local removeErrors 0
          :set xgwPending [/ip firewall connection find where connection-mark="xgw-lan"]
          :foreach xgwID in=$xgwPending do={
            :do { /ip firewall connection remove $xgwID } on-error={ :set removeErrors ($removeErrors + 1) }
          }
          :set xgwPending [/ip firewall connection find where connection-mark="xgw-lan"]
          :local remaining [:len $xgwPending]
          :put ("XGW-CONNTRACK|attempt=" . $xgwTry . "|remaining=" . $remaining . "|remove-errors=" . $removeErrors)
          :if ($remaining = 0) do={ :set xgwClean true }
        } do={ :put ("XGW-CONNTRACK-QUERY-ERROR|" . $xgwCleanError) }
        :if (!$xgwClean) do={ :delay 1s }
      }
    }
    # A flow can disappear during the last removal. Confirm an empty table again.
    :if (!$xgwClean) do={
      :onerror xgwCleanError in={
        :local remaining [:len [/ip firewall connection find where connection-mark="xgw-lan"]]
        :put ("XGW-CONNTRACK-FINAL|remaining=" . $remaining)
        :if ($remaining = 0) do={ :set xgwClean true }
      } do={ :put ("XGW-CONNTRACK-QUERY-ERROR|" . $xgwCleanError) }
    }
    :if (!$xgwClean) do={ :error "XGW: conntrack cleanup incomplete; current container untouched, gate disabled" }
    :set boot [/container get $current start-on-boot]
    :set previousName [:tostr [/container get $previous name]]
    :set switching true
    /container set $current start-on-boot=no
    :local wait 0
    :local stopIssued false

    :while (($wait < 30) && ([/container get $current stopped] != true)) do={
      :if (($stopIssued = false) && ([/container get $current running] = true)) do={
        /container stop $current
        :set stopIssued true
        :put "XGW-ROLLBACK-STOP-ISSUED"
      }
      :delay 2s
      :set wait ($wait + 1)
    }
    :if ([/container get $current stopped] != true) do={ :error "Current container stop timeout" }
    :local stale [/file find where name=$report]
    :if ([:len $stale] = 1) do={ /file remove $stale }
    /container set $current name=$failedName
    /container set $previous name=xgw
    :if ([/container get $current stopped] != true) do={ :error "Current container no longer stopped" }
    :set wait 0
    :local startIssued false
    :while (($wait < 60) && ([/container get $previous running] != true)) do={
      :if (($startIssued = false) && ([/container get $previous stopped] = true)) do={
        /container start $previous
        :set startIssued true
        :put "XGW-ROLLBACK-START-ISSUED"
      }
      :delay 2s
      :set wait ($wait + 1)
    }
    :if ([/container get $previous running] != true) do={ :error "Previous container start timeout" }
    :delay 10s
    :if ([/container get $previous running] != true) do={ :error "Previous container exited" }
    /container set $previous start-on-boot=$boot
    :set wait 0
    :while (($wait < 30) && ([/container get $previous running] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $previous running] != true) do={ :error "Previous container not running after autostart change" }
    :delay 2s
    :if ([/container get $previous running] != true) do={ :error "Previous container not running after autostart change" }
    :put "XGW-ROLLBACK-STARTED; verify panel and Xray; gate remains disabled"
  } do={
    :put ("XGW-ROLLBACK-ERROR|" . $rollbackError)
    :if ($switching = true) do={
      :onerror recoveryError in={
        /container set $previous start-on-boot=no
        :local wait 0
        :local stopIssued false
        :while (($wait < 30) && ([/container get $previous stopped] != true)) do={
          :if (($stopIssued = false) && ([/container get $previous running] = true)) do={
            /container stop $previous
            :set stopIssued true
            :put "XGW-ROLLBACK-RECOVERY-STOP-ISSUED"
          }
          :delay 2s
          :set wait ($wait + 1)
        }
        :if ([/container get $previous stopped] != true) do={
          :error "Recovery: previous container not stopped"
        }
        :if ([/container get $previous name] != $previousName) do={
          /container set $previous name=$previousName
        }
        :if ([/container get $current name] != "xgw") do={
          /container set $current name=xgw
        }
        :set wait 0
        :local startIssued false
        :while (($wait < 60) && ([/container get $current running] != true)) do={
          :if (($startIssued = false) && ([/container get $current stopped] = true)) do={
            /container start $current
            :set startIssued true
            :put "XGW-ROLLBACK-RECOVERY-START-ISSUED"
          }
          :delay 2s
          :set wait ($wait + 1)
        }
        :delay 10s
        :if ([/container get $current running] != true) do={
          :error "Recovery: original container not running"
        }
        /container set $current start-on-boot=$boot
        :set wait 0
        :while (($wait < 30) && ([/container get $current running] != true)) do={ :delay 2s; :set wait ($wait + 1) }
        :if ([/container get $current running] != true) do={ :error "Recovery: original container not running after autostart change" }
        :delay 2s
        :if ([/container get $current running] != true) do={ :error "Recovery: original container not running after autostart change" }
        :put "XGW-ROLLBACK-RECOVERED"
      } do={
        :put ("XGW-ROLLBACK-RECOVERY-ERROR|" . $recoveryError)
      }
    }
    :put "Gate remains disabled if recovery started. Inspect container names and state before proceeding."
  }
}
