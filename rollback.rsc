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
    :for xgwTry from=1 to=3 do={
      :if (!$xgwClean) do={
        :onerror xgwCleanError in={
          :set xgwPending [/ip firewall connection find where connection-mark="xgw-lan"]
          :foreach xgwID in=$xgwPending do={
            :do { /ip firewall connection remove $xgwID } on-error={}
          }
          :set xgwPending [/ip firewall connection find where connection-mark="xgw-lan"]
          :if ([:len $xgwPending] = 0) do={ :set xgwClean true }
        } do={}
        :if (!$xgwClean) do={ :delay 200ms }
      }
    }
    :if (!$xgwClean) do={ :error "XGW: conntrack cleanup incomplete; current container untouched, gate disabled" }
    :set boot [/container get $current start-on-boot]
    :set previousName [:tostr [/container get $previous name]]
    :set switching true
    :put ("DEBUG-CURRENT|" . $current . "|" . [/container get $current name])
    :put ("DEBUG-PREVIOUS|" . $previous . "|" . [/container get $previous name])
    /container set $current start-on-boot=no
    :put ("DEBUG-BEFORE-STOP|running=" . [/container get $current running] . "|stopped=" . [/container get $current stopped])
    :if ([/container get $current running] = true) do={
      /container stop $current
      :put "DEBUG-STOP-ISSUED"
    }
    :local wait 0
    :while (($wait < 30) && ([/container get $current stopped] != true)) do={
      :put ("DEBUG-WAIT|" . $wait . "|running=" . [/container get $current running] . "|stopped=" . [/container get $current stopped])
      :delay 2s
      :set wait ($wait + 1)
    }
    :put ("DEBUG-FINAL|" . $wait . "|running=" . [/container get $current running] . "|stopped=" . [/container get $current stopped])
    :if ([/container get $current stopped] != true) do={ :error "Current container stop timeout" }
    :local stale [/file find where name=$report]
    :if ([:len $stale] = 1) do={ /file remove $stale }
    /container set $current name=$failedName
    /container set $previous name=xgw
    /container start $previous
    :set wait 0
    :while (($wait < 60) && ([/container get $previous running] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $previous running] != true) do={ :error "Previous container start timeout" }
    :delay 10s
    :if ([/container get $previous running] != true) do={ :error "Previous container exited" }
    /container set $previous start-on-boot=$boot
    :put "XGW-ROLLBACK-STARTED; verify panel and Xray; gate remains disabled"
  } do={
    :put ("XGW-ROLLBACK-ERROR|" . $rollbackError)
    :if ($switching = true) do={
      :onerror recoveryError in={
        /container set $previous start-on-boot=no
        :if ([/container get $previous running] = true) do={
          /container stop $previous
        }
        :local wait 0
        :while (($wait < 30) && ([/container get $previous stopped] != true)) do={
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
        /container set $current start-on-boot=$boot
        :if ([/container get $current stopped] = true) do={
          /container start $current
        }
        :set wait 0
        :while (($wait < 60) && ([/container get $current running] != true)) do={
          :delay 2s
          :set wait ($wait + 1)
        }
        :delay 10s
        :if ([/container get $current running] != true) do={
          :error "Recovery: original container not running"
        }
        :put "XGW-ROLLBACK-RECOVERED"
      } do={
        :put ("XGW-ROLLBACK-RECOVERY-ERROR|" . $recoveryError)
      }
    }
    :put "Gate remains disabled if recovery started. Inspect container names and state before proceeding."
  }
}
