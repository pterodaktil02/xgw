from pathlib import Path
p=Path("update.rsc")
s=p.read_text()
def repl(old,new):
    global s
    assert s.count(old)==1, repr(old)
    s=s.replace(old,new,1)
repl(':local xgwUSB "usb1-fs"', ':local xgwUSB ""')
repl(':local xgwSource "registry"', ':local xgwSource "auto"\n  :local xgwCheckOnly false')
repl(':local xgwBase ($xgwUSB . "/xgw-pilot")', ':local xgwBase ""')
repl(':local xgwRoot ($xgwBase . "/root-v" . $xgwVersion)', ':local xgwRoot ""')
repl('# Set repository and explicit release version. Back up /state and /config first.',
     '# Select matching local release automatically, otherwise use versioned GHCR. Back up /state and /config first.')
repl('# xgwRepository = lower-case GitHub owner/repository. "usb" is the offline fallback.',
     '# Default auto: prefer matching TAR beside update.rsc; otherwise use registry.')
start=s.index('    :if ($xgwSource = "registry") do={')
end=s.index('    :set old [/container find where name="xgw-pilot"]',start)
s=s[:start]+r'''    :if (($xgwSource != "auto") && ($xgwSource != "usb") && ($xgwSource != "registry")) do={ :error "Use auto, usb or registry" }
    :if (!($xgwRepository~"^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*\$")) do={ :error "Invalid GitHub owner/repository" }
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
'''+s[end:]
old='    :if (([:len [/container find where name=$xgwNext or name=$xgwPrev or root-dir=$xgwRoot]] + [:len [/file find where name=$xgwRoot]]) > 0) do={ :error "Upgrade target already exists; inspect first" }\n'
repl(old,'')
anchor='    :if (([:len $mounts] = 0) || ([:len $envs] = 0)) do={ :error "Missing existing mount or env lists" }\n'
repl(anchor,anchor+r'''    # Resolve the current persistent data directories, not the TAR disk.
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
    :if ([:pick $oldRoot 0 ([:len $xgwBase] + 1)] != ($xgwBase . "/")) do={ :error "Existing root directory is outside XGW data directory" }
    :set xgwRoot ($xgwBase . "/root-v" . $xgwVersion)
    :local absRoot ("/" . $xgwRoot)
    :if (([:len [/container find where name=$xgwNext or name=$xgwPrev or root-dir=$xgwRoot or root-dir=$absRoot]] + [:len [/file find where name=$xgwRoot]]) > 0) do={ :error "Upgrade target already exists; inspect first" }
''')
repl('    :put "XGW: extracting new image, old container remains running"',r'''    :put ("XGW-UPDATE-FROM|" . $oldTag)
    :put ("XGW-UPDATE-TO|" . $xgwVersion)
    :put ("XGW-UPDATE-SOURCE|" . $xgwSource)
    :put ("XGW-UPDATE-DATA|" . $xgwBase)
    :put ("XGW-UPDATE-ROOT|" . $xgwRoot)
    :if ($xgwSource = "usb") do={ :put ("XGW-UPDATE-TAR|" . $xgwTar) } else={ :put ("XGW-UPDATE-IMAGE|ghcr.io/" . $xgwRepository . ":" . $xgwVersion) }
    :put "XGW-UPDATE-PREFLIGHT-OK"
    :if ($xgwCheckOnly = true) do={ :return true }
    :put "XGW: extracting new image, old container remains running"''')
test=Path("tests/test_install_scripts.py")
t=test.read_text()
assert t.count('self.assertIn(\':local xgwSource "registry"\',src)')==1
t=t.replace('self.assertIn(\':local xgwSource "registry"\',src)','self.assertIn(\':local xgwSource "auto"\',src)',1)
p.write_text(s)
test.write_text(t)
Path("/tmp/update-check.rsc").write_text(s.replace(":local xgwCheckOnly false",":local xgwCheckOnly true",1))
print("PATCH OK; read-only /tmp/update-check.rsc")
