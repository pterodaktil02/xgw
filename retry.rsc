# XGW retry preparation after successful rollback.
# Preserve existing backup and remove only the failed target container.
{
  :local xgwVersion "0.9.4"
  :local xgwCheckOnly false

  :local normalize do={
    :local p [:tostr $1]
    :if ([:pick $p 0 1] = "/") do={
      :set p [:pick $p 1 [:len $p]]
    }
    :return $p
  }

  :local overlap do={
    :local a [:tostr $1]
    :local b [:tostr $2]
    :if ([:pick $b 0 1] = "/") do={
      :set b [:pick $b 1 [:len $b]]
    }
    :if ([:len $b] = 0) do={ :return false }
    :return (($a = $b) || \
      ([:pick $a 0 ([:len $b] + 1)] = ($b . "/")) || \
      ([:pick $b 0 ([:len $a] + 1)] = ($a . "/")))
  }

  :onerror retryError in={
    :local current [/container find where name="xgw"]
    :local failedName ("xgw-failed-v" . $xgwVersion)
    :local failed [/container find where name=$failedName]

    :if (([:len $current] != 1) || ([:len $failed] != 1)) do={
      :error "Expected active and failed XGW containers"
    }

    :if ([/container get $current running] != true) do={
      :error "Current XGW must be running"
    }

    :if (([/container get $failed stopped] != true) || \
         ([/container get $failed start-on-boot] != false)) do={
      :error "Failed container must be stopped without autostart"
    }

    :local mounts [/container get $current mountlists]
    :local envs [/container get $current envlists]
    :local veth [/container get $current interface]

    :if (([:len $mounts] = 0) || ([:len $envs] = 0)) do={
      :error "Missing mount or environment lists"
    }

    :if (([/container get $failed mountlists] != $mounts) || \
         ([/container get $failed envlists] != $envs) || \
         ([/container get $failed interface] != $veth)) do={
      :error "Failed container configuration mismatch"
    }

    :local statePath ""
    :local configPath ""
    :local stateCount 0
    :local configCount 0

    :foreach ml in=[:toarray [:tostr $mounts]] do={
      :foreach m in=[/container mounts find where list=$ml] do={
        :local dst [/container mounts get $m dst]
        :local src [$normalize [/container mounts get $m src]]

        :if ($dst = "/state") do={
          :set statePath $src
          :set stateCount ($stateCount + 1)
        }

        :if ($dst = "/config") do={
          :set configPath $src
          :set configCount ($configCount + 1)
        }
      }
    }

    :if (($stateCount != 1) || ($configCount != 1) || \
         ([:len $statePath] < 7)) do={
      :error "Ambiguous XGW data mounts"
    }

    :if ([:pick $statePath ([:len $statePath] - 6) [:len $statePath]] != "/state") do={
      :error "Unexpected state path"
    }

    :local base [:pick $statePath 0 ([:len $statePath] - 6)]

    :if ($configPath != ($base . "/config")) do={
      :error "Unexpected config path"
    }

    :local root [$normalize [/container get $failed root-dir]]
    :local activeRoot [$normalize [/container get $current root-dir]]

    :if (($root != ($base . "/root-v" . $xgwVersion)) || \
         ($root = $activeRoot) || \
         ([:len [:tostr [/container get $failed layer-dir]]] != 0)) do={
      :error "Unexpected failed container root"
    }

    :local tag [:tostr [/container get $failed tag]]
    :local colon [:find $tag ":"]

    :while ([:typeof $colon] = "num") do={
      :set tag [:pick $tag ($colon + 1) [:len $tag]]
      :set colon [:find $tag ":"]
    }

    :if ($tag != $xgwVersion) do={
      :error "Failed container version mismatch"
    }

    :local oldVersion [:tostr [/container get $current tag]]
    :set colon [:find $oldVersion ":"]

    :while ([:typeof $colon] = "num") do={
      :set oldVersion [:pick $oldVersion ($colon + 1) [:len $oldVersion]]
      :set colon [:find $oldVersion ":"]
    }

    :if ((!($oldVersion~"^[0-9]+[.][0-9]+[.][0-9]+\$")) || \
         ($oldVersion = $xgwVersion) || \
         ($activeRoot != ($base . "/root-v" . $oldVersion))) do={
      :error "Unexpected active container version or root"
    }

    :local failedID [:pick $failed 0]

    :foreach c in=[/container find] do={
      :if ($c != $failedID) do={
        :if ([$overlap $root [/container get $c root-dir]] || \
             [$overlap $root [/container get $c layer-dir]]) do={
          :error "Failed root shared with another container"
        }
      }
    }

    :foreach m in=[/container mounts find] do={
      :if ([$overlap $root [/container mounts get $m src]]) do={
        :error "Failed root overlaps a mount"
      }
    }

    :local backup ($base . "/backup-to-v" . $xgwVersion)
    :local backupID [/file find where name=$backup and type="directory"]
    :local markerPath ($backup . "/complete.txt")
    :local backupConfig ($backup . "/config")
    :local backupState ($backup . "/state")
    :local marker [/file find where name=$markerPath]

    :if (([:len $backupID] != 1) || ([:len $marker] != 1) || \
         ([:len [/file find where name=$backupConfig and type="directory"]] != 1) || \
         ([:len [/file find where name=$backupState and type="directory"]] != 1)) do={
      :error "Complete backup required"
    }

    :local mark [/file get $marker contents]
    :local expected ("XGW-BACKUP|from=" . $oldVersion . "|to=" . $xgwVersion . "|date=")

    :if ([:pick $mark 0 [:len $expected]] != $expected) do={
      :error "Backup version mismatch"
    }

    :local archive ""
    :for i from=1 to=1000 do={
      :if ($archive = "") do={
        :local candidate ($backup . "-archive-" . $i)
        :if ([:len [/file find where name=$candidate]] = 0) do={
          :set archive $candidate
        }
      }
    }

    :if ($archive = "") do={
      :error "No free archive name"
    }

    :local inventory [:toarray ""]
    :local count 0
    :local prefix ($backup . "/")

    :foreach f in=[/file print as-value] do={
      :local n ($f->"name")
      :if ([:pick $n 0 [:len $prefix]] = $prefix) do={
        :local rel [:pick $n [:len $backup] [:len $n]]
        :set ($inventory->$rel) (($f->"type") . "|" . ($f->"size"))
        :set count ($count + 1)
      }
    }

    :put ("XGW-RETRY-ACTIVE|" . $oldVersion)
    :put ("XGW-RETRY-CANDIDATE|" . $failedName . "|" . $root)
    :put ("XGW-RETRY-ARCHIVE|" . $archive)
    :put ("XGW-RETRY-INVENTORY|" . $count)
    :put "XGW-RETRY-PREFLIGHT-OK"

    :if ($xgwCheckOnly = true) do={
      :put "XGW-RETRY-CHECK-ONLY"
      :return true
    }

    :if ([:len [/file find where name=$archive]] != 0) do={
      :error "Archive destination appeared"
    }

    /file set $backupID name=$archive

    :local copied 0
    :set prefix ($archive . "/")

    :foreach f in=[/file print as-value] do={
      :local n ($f->"name")
      :if ([:pick $n 0 [:len $prefix]] = $prefix) do={
        :local rel [:pick $n [:len $archive] [:len $n]]
        :local actual (($f->"type") . "|" . ($f->"size"))

        :if (($inventory->$rel) != $actual) do={
          :error ("Archive inventory mismatch|" . $rel)
        }

        :set copied ($copied + 1)
      }
    }

    :if (($copied != $count) || \
         ([:len [/file find where name=$backup]] != 0)) do={
      :error "Archive inventory count mismatch"
    }

    :local archivedMarkerPath ($archive . "/complete.txt")
    :local archivedMarker [/file find where name=$archivedMarkerPath]

    :if ([:len $archivedMarker] != 1) do={
      :error "Archived marker missing"
    }

    :if ([/file get $archivedMarker contents] != $mark) do={
      :error "Archived marker mismatch"
    }

    :put ("XGW-RETRY-ARCHIVE-OK|" . $archive)

    :if (([/container get $current running] != true) || \
         ([/container get $failed stopped] != true) || \
         ([/container get $failed start-on-boot] != false)) do={
      :error "Container status changed"
    }

    /container remove $failed

    :if (([:len [/container find where name=$failedName]] != 0) || \
         ([:len [/file find where name=$root]] != 0)) do={
      :error "Failed container or root remains"
    }

    :put ("XGW-RETRY-REMOVED|" . $failedName)
    :put "XGW-RETRY-OK"

  } do={
    :put ("XGW-RETRY-ERROR|" . $retryError)
  }
}
