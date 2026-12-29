# XGW retention: run manually ONLY after checking the new Xray and LAN.
# Keep the immediate previous container and all data backups. Never touch unknown roots.
{
  :local xgwCheckOnly false
  :local normalize do={
    :local p [:tostr $1]
    :if ([:pick $p 0 1] = "/") do={ :set p [:pick $p 1 [:len $p]] }
    :return $p
  }
  :local getVersion do={
    :local v [:tostr $1]
    :local colon [:find $v ":"]
    :while ([:typeof $colon] = "num") do={
      :set v [:pick $v ($colon + 1) [:len $v]]
      :set colon [:find $v ":"]
    }
    :if (!($v~"^[0-9]+[.][0-9]+[.][0-9]+\$")) do={ :error "Unknown image version" }
    :return $v
  }
  :local overlap do={
    :local a [:tostr $1]
    :local b [:tostr $2]
    :if ([:pick $b 0 1] = "/") do={ :set b [:pick $b 1 [:len $b]] }
    :if ([:len $b] = 0) do={ :return false }
    :if (($a = $b) || ([:pick $a 0 ([:len $b] + 1)] = ($b . "/")) || ([:pick $b 0 ([:len $a] + 1)] = ($a . "/"))) do={ :return true }
    :return false
  }
  :onerror cleanupError in={
    :local current [/container find where name="xgw"]
    :if ([:len $current] != 1) do={ :error "Expected one active XGW container" }
    :if ([/container get $current running] != true) do={ :error "Current XGW must be running" }
    :local version [$getVersion [/container get $current tag]]
    :local activeRoot [$normalize [/container get $current root-dir]]
    :local mounts [/container get $current mountlists]
    :local envs [/container get $current envlists]
    :local veth [/container get $current interface]
    :if (([:len $mounts] = 0) || ([:len $envs] = 0)) do={ :error "Missing existing mount or env lists" }
    :local stateCount 0
    :local configCount 0
    :local statePath ""
    :local configPath ""
    :foreach ml in=[:toarray [:tostr $mounts]] do={
      :foreach m in=[/container mounts find where list=$ml] do={
        :local dst [:tostr [/container mounts get $m dst]]
        :local src [$normalize [/container mounts get $m src]]
        :if ($dst = "/state") do={ :set statePath $src; :set stateCount ($stateCount + 1) }
        :if ($dst = "/config") do={ :set configPath $src; :set configCount ($configCount + 1) }
      }
    }
    :if (($stateCount != 1) || ($configCount != 1) || ([:len $statePath] < 7)) do={ :error "Ambiguous XGW data mounts" }
    :if ([:pick $statePath ([:len $statePath] - 6) [:len $statePath]] != "/state") do={ :error "Unexpected state path" }
    :local base [:pick $statePath 0 ([:len $statePath] - 6)]
    :if (($configPath != ($base . "/config")) || ($activeRoot != ($base . "/root-v" . $version))) do={ :error "Unexpected XGW directory layout" }
    :local keepName ("xgw-prev-v" . $version)
    :local keep [/container find where name=$keepName]
    :if ([:len $keep] != 1) do={ :error "Immediate previous container missing; nothing removed" }
    :if (([/container get $keep stopped] != true) || ([/container get $keep start-on-boot] != false) || ([/container get $keep interface] != $veth) || ([/container get $keep mountlists] != $mounts) || ([/container get $keep envlists] != $envs)) do={ :error "Immediate previous container is not a valid stopped rollback" }
    :local keepID [:pick $keep 0]
    :local keepVersion [$getVersion [/container get $keep tag]]
    :local keepRoot [$normalize [/container get $keep root-dir]]
    :if (($keepRoot != ($base . "/root-v" . $keepVersion)) || ($keepRoot = $activeRoot) || ([:len [/file find where name=$keepRoot and (type="directory" or type="container store")]] != 1)) do={ :error "Immediate rollback root invalid" }
    :local backup ($base . "/backup-to-v" . $version)
    :local markerPath ($backup . "/complete.txt")
    :local backupConfig ($backup . "/config")
    :local backupState ($backup . "/state")
    :local marker [/file find where name=$markerPath]
    :if (([:len $marker] != 1) || ([:len [/file find where name=$backupConfig and type="directory"]] != 1) || ([:len [/file find where name=$backupState and type="directory"]] != 1)) do={ :error "Complete immediate backup required; nothing removed" }
    :local expected ("XGW-BACKUP|from=" . $keepVersion . "|to=" . $version . "|date=")
    :local mark [/file get $marker contents]
    :if ([:pick $mark 0 [:len $expected]] != $expected) do={ :error "Backup does not match immediate rollback" }

    # Validate all candidates before removal. A mismatched or shared root stops cleanup.
    :local stale [:toarray ""]
    :foreach c in=[/container find where name~"^xgw-prev-v[0-9]+[.][0-9]+[.][0-9]+\$"] do={
      :if ($c != $keepID) do={
        :local name [:tostr [/container get $c name]]
        :if (([/container get $c stopped] != true) || ([/container get $c start-on-boot] != false) || ([/container get $c interface] != $veth) || ([/container get $c mountlists] != $mounts) || ([/container get $c envlists] != $envs)) do={ :error ("Unexpected old container: " . $name) }
        :local root [$normalize [/container get $c root-dir]]
        :local oldVersion [$getVersion [/container get $c tag]]
        :if (($root != ($base . "/root-v" . $oldVersion)) || ($root = $activeRoot) || ($root = $keepRoot) || ([:len [:tostr [/container get $c layer-dir]]] != 0)) do={ :error ("Unexpected old root: " . $name) }
        :foreach other in=[/container find] do={
          :if ($other != $c) do={
            :if ([$overlap $root [/container get $other root-dir]] || [$overlap $root [/container get $other layer-dir]]) do={ :error ("Shared root: " . $name) }
          }
        }
        :foreach m in=[/container mounts find] do={
          :if ([$overlap $root [/container mounts get $m src]]) do={ :error ("Root overlaps a mount: " . $name) }
        }
        :set stale ($stale,$c)
        :put ("XGW-CLEANUP-CANDIDATE|" . $name . "|" . $root)
      }
    }
    :put ("XGW-CLEANUP-KEEP|" . $keepName . "|" . $backup)
    :if ($xgwCheckOnly = true) do={ :return true }
    :foreach c in=$stale do={
      :if (([/container get $current running] != true) || ([/container get $keep stopped] != true) || ([/container get $c stopped] != true) || ([/container get $c start-on-boot] != false)) do={ :error "Container status changed; cleanup stopped" }
      :local name [:tostr [/container get $c name]]
      :local root [$normalize [/container get $c root-dir]]
      # RouterOS removes the container's own root. Never recursively delete an
      # unknown directory on failure; report it for manual inspection.
      /container remove $c
      :if ([:len [/file find where name=$root]] > 0) do={ :put ("XGW-CLEANUP-ROOT-REMAINS|" . $root) }
      :put ("XGW-CLEANUP-REMOVED|" . $name)
    }
    :put "XGW-CLEANUP-OK"
  } do={ :put ("XGW-CLEANUP-ERROR|" . $cleanupError) }
}
