# XGW updater from GitHub Container Registry (USB TAR fallback). RouterOS 7.25+, ARM64.
# Select matching local release automatically, otherwise use pinned GHCR. Snapshot stopped data before switching.
{
  :local xgwUSB ""
  :local xgwSource "auto"
  :local xgwCheckOnly false
  :local xgwRepository "pterodaktil02/xgw"
  :local xgwVersion "0.9.4"
  # One-shot release pin, supplied by the SHA-512 verified Terminal command.
  :global xgwReleasePin
  :local xgwPin ""
  :if ([:typeof $xgwReleasePin] = "str") do={ :set xgwPin $xgwReleasePin }
  :set xgwReleasePin ""
  :local xgwDigest ""
  :local xgwImageID ""
  # Default auto: prefer matching TAR beside update.rsc; otherwise use registry.
  :local xgwBase ""
  :local xgwTar ""
  :local xgwSuffix ("/xgw-" . $xgwVersion . "-arm64.tar")
  :local xgwRoot ""
  :local xgwNext ("xgw-next-v" . $xgwVersion)
  :local xgwPrev ("xgw-prev-v" . $xgwVersion)
  :local old ""
  :local next ""
  :local swap false
  :local oldBoot false
  :onerror xgwError in={
    :if ([/system resource get architecture-name] != "arm64") do={ :error "ARM64 required" }
    :if (!($xgwVersion~"^[0-9]+[.][0-9]+[.][0-9]+\$")) do={ :error "Set an explicit release version" }
    :if (($xgwSource != "auto") && ($xgwSource != "usb") && ($xgwSource != "registry")) do={ :error "Use auto, usb or registry" }
    :if (!($xgwRepository~"^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*\$")) do={ :error "Invalid GitHub owner/repository" }
    :if ([:len $xgwPin] > 0) do={
      :local prefix ($xgwVersion . "@")
      :local n [:len $prefix]
      :if (([:len $xgwPin] != ($n + 136)) || ([:pick $xgwPin 0 $n] != $prefix)) do={ :error "Release pin version or length mismatch" }
      :set xgwDigest [:pick $xgwPin $n ($n + 71)]
      :set xgwImageID [:pick $xgwPin ($n + 72) [:len $xgwPin]]
      :if (([:pick $xgwPin ($n + 71) ($n + 72)] != "@") || (!($xgwDigest~"^sha256:[0-9a-f]+\$")) || (!($xgwImageID~"^[0-9a-f]+\$"))) do={ :error "Invalid release image pin" }
    }
    :if ($xgwSource != "registry") do={
      :local xgwMatches 0
      :foreach d in=[/disk find where fs=ext4 and mount-read-only=no] do={
        :local mountName [:tostr [/disk get $d mount-point]]
        :if (([:len $mountName] > 0) && (($xgwUSB = "") || ($xgwUSB = $mountName))) do={
          :if ([:len [/file find where name=$mountName and type="disk"]] = 1) do={
            :foreach f in=[/file find] do={
              :local n [:tostr [/file get $f name]]
              :if ([:pick $n 0 ([:len $mountName] + 1)] = ($mountName . "/")) do={
                :if ([:len $n] >= [:len $xgwSuffix]) do={
                  :if ([:pick $n ([:len $n] - [:len $xgwSuffix]) [:len $n]] = $xgwSuffix) do={
                    :local folder [:pick $n 0 ([:len $n] - [:len $xgwSuffix])]
                    :local updater ($folder . "/update.rsc")
                    :if ([:len [/file find where name=$updater]] = 1) do={
                      :set xgwTar $n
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
      :if (($xgwMatches > 1) || (($xgwSource = "usb") && ($xgwMatches != 1))) do={ :error "Expected exactly one matching ARM64 TAR beside update.rsc" }
      :if ($xgwMatches = 1) do={ :set xgwSource "usb" } else={ :set xgwSource "registry" }
    }
    :if (($xgwSource = "registry") && ($xgwDigest = "")) do={ :error "Registry image requires the verified release command; use release notes or verified offline TAR" }
    :local image ("ghcr.io/" . $xgwRepository . ":" . $xgwVersion . "@" . $xgwDigest)
    :set old [/container find where name="xgw"]
    :if ([:len $old] != 1) do={ :error "Expected a single xgw container; 0.9.0 and older require clean installation" }
    :local oldTag [:tostr [/container get $old tag]]
    :local oldVersion $oldTag
    :local colon [:find $oldVersion ":"]
    :while ([:typeof $colon] = "num") do={
      :set oldVersion [:pick $oldVersion ($colon + 1) [:len $oldVersion]]
      :set colon [:find $oldVersion ":"]
    }
    :if (!($oldVersion~"^[0-9]+[.][0-9]+[.][0-9]+\$")) do={ :error "Unknown existing XGW version" }
    :if (($oldTag = $xgwVersion) || ([:pick $oldTag ([:len $oldTag] - [:len $xgwVersion] - 1) [:len $oldTag]] = (":" . $xgwVersion))) do={ :error "Requested version already installed" }
    :if ([/container get $old running] != true) do={ :error "Current container must be running" }
    :local veth [/container get $old interface]
    :local mounts [/container get $old mountlists]
    :local envs [/container get $old envlists]
    :local dns [/container get $old dns]
    :set oldBoot [/container get $old start-on-boot]
    :if (([:len $mounts] = 0) || ([:len $envs] = 0)) do={ :error "Missing existing mount or env lists" }
    # Resolve the current persistent data directories, not the TAR disk.
    :local stateCount 0
    :local configCount 0
    :local statePath ""
    :local configPath ""
    :foreach ml in=[:toarray [:tostr $mounts]] do={
      :foreach m in=[/container mounts find where list=$ml] do={
        :local dst [:tostr [/container mounts get $m dst]]
        :local src [:tostr [/container mounts get $m src]]
        :if ([:pick $src 0 1] = "/") do={ :set src [:pick $src 1 [:len $src]] }
        :if ($dst = "/state") do={
          :set stateCount ($stateCount + 1)
          :set statePath $src
        }
        :if ($dst = "/config") do={
          :set configCount ($configCount + 1)
          :set configPath $src
        }
      }
    }
    :if (($stateCount != 1) || ($configCount != 1) || ([:len $statePath] < 7)) do={ :error "Expected one config and one state mount" }
    :if ([:pick $statePath ([:len $statePath] - 6) [:len $statePath]] != "/state") do={ :error "Unsupported state mount layout" }
    :set xgwBase [:pick $statePath 0 ([:len $statePath] - 6)]
    :if ($configPath != ($xgwBase . "/config")) do={ :error "Config and state must share the XGW data directory" }
    :local slash [:find $xgwBase "/"]
    :if ([:typeof $slash] != "num") do={ :error "Data directory is not on mounted disk" }
    :local storage [:pick $xgwBase 0 $slash]
    :if (([:len [/file find where name=$storage and type="disk"]] != 1) || ([:len [/disk find where mount-point=$storage and fs=ext4 and mount-read-only=no]] != 1)) do={ :error "XGW data disk not mounted writable ext4" }
    :if (([:len [/file find where name=$statePath and type="directory"]] != 1) || ([:len [/file find where name=$configPath and type="directory"]] != 1)) do={ :error "Existing XGW data directories missing" }
    :local oldRoot [:tostr [/container get $old root-dir]]
    :if ([:pick $oldRoot 0 1] = "/") do={ :set oldRoot [:pick $oldRoot 1 [:len $oldRoot]] }
    :if ($oldRoot != ($xgwBase . "/root-v" . $oldVersion)) do={ :error "Unexpected existing XGW root directory" }
    :local retryJournal ($xgwBase . "/retry-to-v" . $xgwVersion . ".txt")
    :if ([:len [/file find where name=$retryJournal]] != 0) do={ :error "Unfinished retry journal; finish retry preparation first" }
    :local backup ($xgwBase . "/backup-to-v" . $xgwVersion)
    :if ([:len [/file find where name=$backup]] != 0) do={ :error "Upgrade backup already exists; preserve or move it before retry" }
    :put ("XGW-UPDATE-BACKUP|" . $backup)
    :set xgwRoot ($xgwBase . "/root-v" . $xgwVersion)
    :local absRoot ("/" . $xgwRoot)
    :if (([:len [/container find where name=$xgwNext or name=$xgwPrev or root-dir=$xgwRoot or root-dir=$absRoot]] + [:len [/file find where name=$xgwRoot]]) > 0) do={ :error "Upgrade target already exists; inspect first" }
    :local gate [/ip firewall mangle find where comment="XGW-LAN gate" and chain=prerouting and action=jump and jump-target=xgw-lan]
    :if (([:len $gate] > 1) || ([:len [/ip firewall mangle find where comment="XGW-LAN gate" or jump-target="xgw-lan"]] != [:len $gate])) do={ :error "Ambiguous XGW gate" }
    :put ("XGW-UPDATE-FROM|" . $oldTag)
    :put ("XGW-UPDATE-TO|" . $xgwVersion)
    :put ("XGW-UPDATE-SOURCE|" . $xgwSource)
    :put ("XGW-UPDATE-DATA|" . $xgwBase)
    :put ("XGW-UPDATE-ROOT|" . $xgwRoot)
    :if ($xgwSource = "usb") do={ :put ("XGW-UPDATE-TAR|" . $xgwTar) } else={ :put ("XGW-UPDATE-IMAGE|" . $image) }
    :put "XGW-UPDATE-PREFLIGHT-OK"
    :if ($xgwCheckOnly = true) do={ :return true }
    :put "XGW: extracting new image, old container remains running"
    :if ($xgwSource = "registry") do={
      /container add name=$xgwNext remote-image=$image check-certificate=yes interface=$veth root-dir=$xgwRoot mountlists=$mounts envlists=$envs dns=$dns logging=yes start-on-boot=no restart-policy=no
    } else={
      /container add name=$xgwNext file=$xgwTar interface=$veth root-dir=$xgwRoot mountlists=$mounts envlists=$envs dns=$dns logging=yes start-on-boot=no restart-policy=no
    }
    :set next [/container find where name=$xgwNext]
    :if ([:len $next] != 1) do={ :error "New container not created" }
    :local wait 0
    :while (($wait < 180) && ([/container get $next stopped] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $next stopped] != true) do={ :error "Extraction timeout; old container untouched" }
    :local tag [:tostr [/container get $next tag]]
    :if (($tag != $xgwVersion) && ([:pick $tag ([:len $tag] - [:len $xgwVersion] - 1) [:len $tag]] != (":" . $xgwVersion))) do={ :error "Unexpected image tag; old container untouched" }
    :if (([:tostr [/container get $next os]] != "linux") || ([:tostr [/container get $next arch]] != "arm64")) do={ :error "Unexpected image platform" }
    :if ($xgwSource = "registry") do={
      :local expectedTag ("ghcr.io/" . $xgwRepository . "@" . $xgwDigest . ":" . $xgwVersion)
      :if ($tag != $expectedTag) do={ :error "Unexpected image digest tag" }
    }
    :if ($xgwImageID != "") do={
      :if ([:tostr [/container get $next image-id]] != $xgwImageID) do={ :error "Unexpected image config ID" }
      :put "XGW-IMAGE-ID-OK"
    } else={
      :put "XGW: offline TAR; verify SHA512SUMS on trusted computer before import"
    }
    :put "XGW: disabling diversion and switching containers"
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
    :if (!$xgwClean) do={ :error "XGW: conntrack cleanup incomplete; old container untouched, gate disabled" }
    # Repair the exact old watchdog condition in place; preserve custom code and scheduler.
    :local watchID [/system scheduler find where name="XGW-LAN-watchdog"]
    :local scriptID [/system script find where name="XGW-LAN-fail-open"]
    :if (([:len $watchID] > 0) || ([:len $scriptID] > 0) || ([:len $gate] > 0)) do={
      :if (([:len $watchID] != 1) || ([:len $scriptID] != 1)) do={ :error "XGW watchdog missing or ambiguous; gate disabled" }
      :if ([/system scheduler get $watchID on-event] != "/system script run XGW-LAN-fail-open") do={ :error "Unexpected XGW watchdog event; gate disabled" }
      :local watchSource [:tostr [/system script get $scriptID source]]
      :local oldCondition ":if (\$alive = false) do={"
      :local newCondition ":if (\$alive != true) do={"
      :local pos [:find $watchSource $oldCondition]
      :local fixed [:find $watchSource $newCondition]
      :if ([:typeof $pos] = "num") do={
        :if (([:typeof $fixed] = "num") || ([:typeof [:find $watchSource $oldCondition ($pos + 1)]] = "num")) do={ :error "Ambiguous XGW watchdog condition; gate disabled" }
        :set watchSource ([:pick $watchSource 0 $pos] . $newCondition . [:pick $watchSource ($pos + [:len $oldCondition]) [:len $watchSource]])
        /system script set $scriptID source=$watchSource
        :if ([:typeof [:find [:tostr [/system script get $scriptID source]] $newCondition]] != "num") do={ :error "Watchdog update not verified; gate disabled" }
        :put "XGW-WATCHDOG-UPDATED"
      } else={
        :if ([:typeof $fixed] != "num") do={ :error "Unknown XGW watchdog condition; gate disabled" }
        :put "XGW-WATCHDOG-OK"
      }
    }
    :set swap true
    /container set $old start-on-boot=no
    :set wait 0
    :local stopIssued false
    :while (($wait < 30) && ([/container get $old stopped] != true)) do={
      :if (($stopIssued = false) && ([/container get $old running] = true)) do={
        /container stop $old
        :set stopIssued true
        :put "XGW-UPDATE-STOP-ISSUED"
      }
      :delay 2s
      :set wait ($wait + 1)
    }
    :if ([/container get $old stopped] != true) do={ :error "Old container stop timeout" }
    # Both persistent trees are quiescent; do not copy live SQLite/Geo state.
    # A completion marker is written only after the copies and inventory checks.
    :put "XGW: copying stopped config and state; please wait"
    /file add name=$backup type=directory
    :foreach part in=[:toarray "config,state"] do={
      :local src ($xgwBase . "/" . $part)
      :local dst ($backup . "/" . $part)
      :local started [:timestamp]
      :local prefix ($src . "/")
      :local items [:toarray ""]
      :foreach f in=[/file print as-value] do={
        :local n ($f->"name")
        :if ([:pick $n 0 [:len $prefix]] = $prefix) do={
          :set ($items->[:len $items]) $f
        }
      }
      :local dirs 0
      :local files 0
      :local bytes 0
      :local created 0

      /file add name=$dst type=directory

      :foreach f in=$items do={
        :if (($f->"type") = "directory") do={
          :set dirs ($dirs + 1)
        }
      }

      :while ($created < $dirs) do={
        :local before $created
        :foreach f in=$items do={
          :if (($f->"type") = "directory") do={
            :local n ($f->"name")
            :local target ($dst . [:pick $n [:len $src] [:len $n]])
            :if ([:len [/file find where name=$target]] = 0) do={
              :do {
                /file add name=$target type=directory
                :set created ($created + 1)
              } on-error={}
            }
          }
        }
        :if ($created = $before) do={
          :error "Backup directory creation stalled"
        }
      }

      :put ("XGW-BACKUP-DIRECTORIES|" . $part . "|" . $created)

      :foreach f in=$items do={
        :if (($f->"type") != "directory") do={
          :local n ($f->"name")
          :local target ($dst . [:pick $n [:len $src] [:len $n]])
          /file copy ($f->".id") name=$target
          :set files ($files + 1)
          :set bytes ($bytes + ($f->"size"))
          :if (($files % 20) = 0) do={
            :put ("XGW-BACKUP-PROGRESS|" . $part . "|" . $files . "|" . ([:timestamp] - $started))
          }
        }
      }

      :local inventory [:toarray ""]
      :local copied [:toarray ""]
      :local dstPrefix ($dst . "/")
      :foreach f in=[/file print as-value] do={
        :local n ($f->"name")
        :if ([:pick $n 0 [:len $dstPrefix]] = $dstPrefix) do={
          :set ($copied->[:len $copied]) $f
        }
      }

      :if ([:len $copied] != [:len $items]) do={
        :error "Backup inventory count mismatch"
      }

      :foreach f in=$copied do={
        :local n ($f->"name")
        :local rel [:pick $n [:len $dst] [:len $n]]
        :set ($inventory->$rel) (($f->"type") . "|" . ($f->"size"))
      }

      :foreach f in=$items do={
        :local n ($f->"name")
        :local rel [:pick $n [:len $src] [:len $n]]
        :local expected (($f->"type") . "|" . ($f->"size"))
        :if (($inventory->$rel) != $expected) do={
          :error ("Backup inventory mismatch|" . $rel)
        }
      }

      :put ("XGW-BACKUP-VERIFIED|" . $part . "|entries=" . [:len $items] . "|bytes=" . $bytes . "|time=" . ([:timestamp] - $started))
      :put ("XGW-BACKUP-COPIED|" . $part . "|" . $files)
    }
    :local marker ($backup . "/complete.txt")
    :local mark ("XGW-BACKUP|from=" . $oldVersion . "|to=" . $xgwVersion . "|date=" . [/system clock get date] . "|time=" . [/system clock get time])
    /file add name=$marker type=file
    /file set [find where name=$marker] contents=$mark
    :if ([/file get [find where name=$marker] contents] != $mark) do={ :error "Backup marker write failed" }
    :put ("XGW-BACKUP-OK|" . $backup)
    # The saved RouterOS report predates gate shutdown and is no longer valid.
    :local stalePath ($statePath . "/web/router-observed.json")
    :local stale [/file find where name=$stalePath]
    :if ([:len $stale] = 1) do={ /file remove $stale }
    /container set $old name=$xgwPrev
    /container set $next name=xgw
    :if ([/container get $old stopped] != true) do={ :error "Old container no longer stopped" }
    :set wait 0
    :local startIssued false
    :while (($wait < 60) && ([/container get $next running] != true)) do={
      :if (($startIssued = false) && ([/container get $next stopped] = true)) do={
        /container start $next
        :set startIssued true
        :put "XGW-UPDATE-START-ISSUED"
      }
      :delay 2s
      :set wait ($wait + 1)
    }
    :if ([/container get $next running] != true) do={ :error "New container start timeout" }
    :delay 10s
    :if ([/container get $next running] != true) do={ :error "New container exited" }
    /container set $next start-on-boot=$oldBoot
    :set wait 0
    :while (($wait < 30) && ([/container get $next running] != true)) do={ :delay 2s; :set wait ($wait + 1) }
    :if ([/container get $next running] != true) do={ :error "New container not running after autostart change" }
    :delay 2s
    :if ([/container get $next running] != true) do={ :error "New container not running after autostart change" }
    :put ("XGW: previous container kept as " . $xgwPrev)
    :put "XGW: open panel and verify Xray. Gate remains disabled until manual confirmation."
    :put "XGW: after verification run the cleanup command from Updates; keep the immediate previous container."
    :put "XGW-UPDATE-STARTED"
  } do={
    :put ("XGW-UPDATE-ERROR|" . $xgwError)
    :if ($swap) do={
      :onerror rollbackError in={
        :if ([:len $next] = 1) do={
          /container set $next start-on-boot=no
          :local wait 0
          :local stopIssued false
          :while (($wait < 30) && ([/container get $next stopped] != true)) do={
            :if (($stopIssued = false) && ([/container get $next running] = true)) do={
              /container stop $next
              :set stopIssued true
              :put "XGW-UPDATE-RECOVERY-STOP-ISSUED"
            }
            :delay 2s
            :set wait ($wait + 1)
          }
          :if ([/container get $next stopped] != true) do={ :error "New container not stopped; manual recovery required" }
          :if ([/container get $next name] != $xgwNext) do={ /container set $next name=$xgwNext }
        }
        :if ([/container get $old name] != "xgw") do={ /container set $old name=xgw }
        :local wait 0
        :local startIssued false
        :while (($wait < 60) && ([/container get $old running] != true)) do={
          :if (($startIssued = false) && ([/container get $old stopped] = true)) do={
            /container start $old
            :set startIssued true
            :put "XGW-UPDATE-RECOVERY-START-ISSUED"
          }
          :delay 2s
          :set wait ($wait + 1)
        }
        :if ([/container get $old running] != true) do={ :error "Recovery: original container start timeout" }
        :delay 10s
        :if ([/container get $old running] != true) do={ :error "Recovery: original container exited" }
        /container set $old start-on-boot=$oldBoot
        :set wait 0
        :while (($wait < 30) && ([/container get $old running] != true)) do={ :delay 2s; :set wait ($wait + 1) }
        :if ([/container get $old running] != true) do={ :error "Recovery: original container not running after autostart change" }
        :delay 2s
        :if ([/container get $old running] != true) do={ :error "Recovery: original container not running after autostart change" }
        :put "XGW-ROLLBACK-REQUESTED; verify old core, gate is disabled"
      } do={ :put ("XGW-ROLLBACK-ERROR|" . $rollbackError) }
    }
  }
}
