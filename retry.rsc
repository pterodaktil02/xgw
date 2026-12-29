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

  # Stable, path-relative inventory plus completion marker; NOT a content hash of data files.
  :local fingerprint do={
    :local dir [:tostr $1]
    :local expected [:tostr $2]
    :local markerPath ($dir . "/complete.txt")
    :local configPath ($dir . "/config")
    :local statePath ($dir . "/state")
    :local marker [/file find where name=$markerPath]
    :if (([:len [/file find where name=$dir and type="directory"]] != 1) || \
         ([:len $marker] != 1) || \
         ([:len [/file find where name=$configPath and type="directory"]] != 1) || \
         ([:len [/file find where name=$statePath and type="directory"]] != 1)) do={
      :error "Complete backup required"
    }
    :local mark [:tostr [/file get $marker contents]]
    :if ([:pick $mark 0 [:len $expected]] != $expected) do={ :error "Backup version mismatch" }
    :local prefix ($dir . "/")
    :local inventory [:toarray ""]
    :local count 0
    :foreach f in=[/file print as-value] do={
      :local n ($f->"name")
      :if ([:pick $n 0 [:len $prefix]] = $prefix) do={
        :local rel [:pick $n [:len $dir] [:len $n]]
        :set ($inventory->$rel) (($f->"type") . "|" . ($f->"size"))
        :set count ($count + 1)
      }
    }
    :if (($count < 3) || ([:len $inventory] != $count)) do={ :error "Invalid backup inventory" }
    # Associative array keys are ordered; include lengths to avoid ambiguous concatenation.
    :local hash [:convert $mark from=raw to=hex transform=sha512]
    :foreach rel,desc in=$inventory do={
      :local line ($hash . [:len $rel] . ":" . $rel . [:len $desc] . ":" . $desc)
      :set hash [:convert $line from=raw to=hex transform=sha512]
    }
    :put ("XGW-RETRY-INVENTORY|" . $count)
    :return $hash
  }

  :onerror retryError in={
    :local current [/container find where name="xgw"]
    :local failedName ("xgw-failed-v" . $xgwVersion)
    :local failed [/container find where name=$failedName]

    :if (([:len $current] != 1) || ([:len $failed] > 1)) do={
      :error "Expected unique active and at most one failed XGW container"
    }

    :if ([/container get $current running] != true) do={
      :error "Current XGW must be running"
    }

    :local mounts [/container get $current mountlists]
    :local envs [/container get $current envlists]
    :local veth [/container get $current interface]

    :if (([:len $mounts] = 0) || ([:len $envs] = 0)) do={
      :error "Missing mount or environment lists"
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

    :local slash [:find $base "/"]
    :if ([:typeof $slash] != "num") do={ :error "Data directory is not on mounted disk" }
    :local storage [:pick $base 0 $slash]
    :if (([:len [/file find where name=$storage and type="disk"]] != 1) || ([:len [/disk find where mount-point=$storage and fs=ext4 and mount-read-only=no]] != 1)) do={ :error "XGW data disk not mounted writable ext4" }
    :if (([:len [/file find where name=$statePath and type="directory"]] != 1) || ([:len [/file find where name=$configPath and type="directory"]] != 1)) do={ :error "Existing XGW data directories missing" }
    :local root ($base . "/root-v" . $xgwVersion)
    :local activeRoot [$normalize [/container get $current root-dir]]
    :local colon
    :local failedImage ""
    :if ([:len $failed] = 1) do={
      :if (([/container get $failed stopped] != true) || ([/container get $failed start-on-boot] != false)) do={ :error "Failed container must be stopped without autostart" }
      :if (([/container get $failed mountlists] != $mounts) || ([/container get $failed envlists] != $envs) || ([/container get $failed interface] != $veth)) do={ :error "Failed container configuration mismatch" }
      :if (([$normalize [/container get $failed root-dir]] != $root) || ([:len [:tostr [/container get $failed layer-dir]]] != 0)) do={ :error "Unexpected failed container root" }
      :local tag [:tostr [/container get $failed tag]]
      :set colon [:find $tag ":"]
      :while ([:typeof $colon] = "num") do={
        :set tag [:pick $tag ($colon + 1) [:len $tag]]
        :set colon [:find $tag ":"]
      }
      :if ($tag != $xgwVersion) do={ :error "Failed container version mismatch" }
      :set failedImage [:tostr [/container get $failed image-id]]
      :if (([:len $failedImage] != 64) || (!($failedImage~"^[0-9a-f]+\$"))) do={ :error "Unknown failed image identity" }
    } else={
      :if ([:len [/file find where name=$root]] != 0) do={ :error "Failed root exists without its container; inspect manually" }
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

    :local failedID ""
    :if ([:len $failed] = 1) do={ :set failedID [:pick $failed 0] }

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
    :local journal ($base . "/retry-to-v" . $xgwVersion . ".txt")
    :local journalID [/file find where name=$journal]
    :local backupID [/file find where name=$backup and type="directory"]
    :local expected ("XGW-BACKUP|from=" . $oldVersion . "|to=" . $xgwVersion . "|date=")
    :local archive ""
    :local archiveIndex 0
    :local digest ""
    :local imageID ""
    :local record ""
    :local resumed false

    :if ([:len $journalID] > 1) do={ :error "Ambiguous retry journal" }
    :if ([:len $journalID] = 1) do={
      # Resume only a transaction for these exact versions, archive index and failed image.
      :set record [:tostr [/file get $journalID contents]]
      :local sep [:find $record "|"]
      :if ([:typeof $sep] != "num") do={ :error "Invalid retry journal; preserve for inspection" }
      :local indexText [:pick $record 0 $sep]
      :set archiveIndex [:tonum $indexText]
      :if (([:typeof $archiveIndex] != "num") || ($archiveIndex < 1) || ($archiveIndex > 1000) || ([:tostr $archiveIndex] != $indexText)) do={ :error "Invalid retry archive index" }
      :local header ($archiveIndex . "|" . $oldVersion . "|" . $xgwVersion . "|")
      :local n [:len $header]
      :if (([:len $record] != ($n + 193)) || ([:pick $record 0 $n] != $header) || ([:pick $record ($n + 128) ($n + 129)] != "|")) do={ :error "Retry journal version or length mismatch" }
      :set digest [:pick $record $n ($n + 128)]
      :set imageID [:pick $record ($n + 129) [:len $record]]
      :if ((!($digest~"^[0-9a-f]+\$")) || (!($imageID~"^[0-9a-f]+\$"))) do={ :error "Invalid retry journal fingerprint" }
      :if (([:len $failed] = 1) && ($imageID != $failedImage)) do={ :error "Retry journal image mismatch" }
      :set archive ($backup . "-archive-" . $archiveIndex)
      :set resumed true
    } else={
      :if ([:len $failed] != 1) do={
        :if ([:len [/file find where name=$backup]] = 0) do={ :put "XGW-RETRY-NOTHING-TO-DO"; :return true }
        :error "Expected failed XGW container; backup retained"
      }
      :if ([:len $backupID] != 1) do={ :error "Complete backup required" }
      :for i from=1 to=1000 do={
        :if ($archive = "") do={
          :local candidate ($backup . "-archive-" . $i)
          :if ([:len [/file find where name=$candidate]] = 0) do={
            :set archive $candidate
            :set archiveIndex $i
          }
        }
      }
      :if ($archive = "") do={ :error "No free archive name" }
      :set digest [$fingerprint $backup $expected]
      :set imageID $failedImage
      :set record ($archiveIndex . "|" . $oldVersion . "|" . $xgwVersion . "|" . $digest . "|" . $imageID)
    }

    # Never rename a directory used by a container or a mount.
    :foreach c in=[/container find] do={
      :foreach path in=($backup,$archive,$journal) do={
        :if ([$overlap $path [/container get $c root-dir]] || [$overlap $path [/container get $c layer-dir]]) do={ :error "Retry path overlaps a container" }
      }
    }
    :foreach m in=[/container mounts find] do={
      :foreach path in=($backup,$archive,$journal) do={
        :if ([$overlap $path [/container mounts get $m src]]) do={ :error "Retry path overlaps a mount" }
      }
    }
    :local archiveID [/file find where name=$archive and type="directory"]
    :local backupPresent [:len [/file find where name=$backup]]
    :local archivePresent [:len [/file find where name=$archive]]
    :if (($backupPresent + $archivePresent) != 1) do={ :error "Ambiguous retry backup/archive; nothing removed" }
    :if ($backupPresent = 1) do={
      :if (([:len $failed] != 1) || ([:len $backupID] != 1)) do={ :error "Cannot archive without failed container and backup" }
      :if ([$fingerprint $backup $expected] != $digest) do={ :error "Retry backup inventory mismatch" }
    } else={
      :if (($resumed != true) || ([:len $archiveID] != 1)) do={ :error "Archive appeared without a verified journal" }
      :if ([$fingerprint $archive $expected] != $digest) do={ :error "Archive inventory mismatch" }
    }

    :put ("XGW-RETRY-ACTIVE|" . $oldVersion)
    :put ("XGW-RETRY-CANDIDATE|" . $failedName . "|" . $root)
    :put ("XGW-RETRY-ARCHIVE|" . $archive)
    :put "XGW-RETRY-PREFLIGHT-OK"
    :if ($resumed = true) do={ :put "XGW-RETRY-RESUMED" }
    :if ($xgwCheckOnly = true) do={ :put "XGW-RETRY-CHECK-ONLY"; :return true }

    # Persist intent BEFORE renaming. A partial/invalid journal fails closed.
    :if ($resumed = false) do={
      :if ([:len [/file find where name=$journal]] != 0) do={ :error "Retry journal appeared" }
      /file add name=$journal type=file
      :set journalID [/file find where name=$journal]
      :if ([:len $journalID] != 1) do={ :error "Retry journal missing" }
      /file set $journalID contents=$record
    }
    :if ([/file get $journalID contents] != $record) do={ :error "Retry journal write/verify failed" }
    :put ("XGW-RETRY-JOURNAL-OK|" . $journal)

    :if ($backupPresent = 1) do={
      :if ([:len [/file find where name=$archive]] != 0) do={ :error "Archive destination appeared" }
      /file set $backupID name=$archive
    }
    :if ([:len [/file find where name=$backup]] != 0) do={ :error "Backup still exists after rename" }
    :if ([$fingerprint $archive $expected] != $digest) do={ :error "Archive inventory mismatch" }
    :put ("XGW-RETRY-ARCHIVE-OK|" . $archive)

    :if ([/container get $current running] != true) do={ :error "Current container status changed" }
    :if ([:len $failed] = 1) do={
      :if (([/container get $failed stopped] != true) || ([/container get $failed start-on-boot] != false) || \
           ([:tostr [/container get $failed image-id]] != $imageID) || \
           ([$normalize [/container get $failed root-dir]] != $root) || \
           ([:len [:tostr [/container get $failed layer-dir]]] != 0)) do={ :error "Failed container identity/status changed" }
      :foreach c in=[/container find] do={
        :if ($c != $failedID) do={
          :if ([$overlap $root [/container get $c root-dir]] || [$overlap $root [/container get $c layer-dir]]) do={ :error "Failed root shared with another container" }
        }
      }
      :foreach m in=[/container mounts find] do={
        :if ([$overlap $root [/container mounts get $m src]]) do={ :error "Failed root overlaps a mount" }
      }
      /container remove $failed
      :put ("XGW-RETRY-REMOVED|" . $failedName)
    }
    :if (([:len [/container find where name=$failedName]] != 0) || ([:len [/file find where name=$root]] != 0)) do={ :error "Failed container or root remains" }
    # Only the small transaction journal is deleted, never a data backup.
    /file remove $journalID
    :put "XGW-RETRY-OK"

  } do={
    :put ("XGW-RETRY-ERROR|" . $retryError)
  }
}
