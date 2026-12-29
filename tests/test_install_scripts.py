"""Static deployment checks. RouterOS syntax/runtime is tested on hardware."""
import json,re,unittest
from pathlib import Path
ROOT=Path(__file__).parent.parent

class InstallTests(unittest.TestCase):
    def test_clean_names_and_no_old_upgrade_path(self):
        install=(ROOT/'install.rsc').read_text()
        update=(ROOT/'update.rsc').read_text()
        rollback=(ROOT/'rollback.rsc').read_text()
        self.assertIn('($xgwUSB . "/xgw")',install)
        self.assertIn('/container add name=xgw ',install)
        self.assertIn('name="xgw"',update)
        self.assertIn('0.9.0 and older require clean installation',update)
        self.assertIn('name="xgw"',rollback)
        for script in (install,update,rollback,(ROOT/'router_policy.py').read_text()):
            self.assertNotIn('xgw-'+'pilot',script)
            self.assertNotIn('XGW-'+'TEST',script)

    def test_online_install_selects_storage_and_pinned_image(self):
        src=(ROOT/'install.rsc').read_text()
        self.assertIn(':local xgwSource "auto"',src)
        self.assertIn(':local xgwVersion "0.9.4"',src)
        self.assertIn('($xgwDiskCount != 1)',src)
        self.assertIn('($xgwMatches > 1)',src)
        self.assertIn(':set xgwUSB $xgwTarDisk',src)
        self.assertIn(':set xgwUSB $xgwDisk',src)
        self.assertIn('("ghcr.io/" . $xgwRepository . ":" . $xgwVersion . "@" . $xgwDigest)',src)
        self.assertIn('remote-image=$xgwImage check-certificate=yes',src)
        self.assertIn('file=$xgwTar',src)
        self.assertNotIn('/container config set',src)
        self.assertLess(src.index('XGW-PREFLIGHT-OK'),src.index('/file add name=$xgwBase'))
        self.assertLess(src.index('Unexpected image tag'),src.index('/container start $ct'))
        for name in ('README.md','INSTALL.md'):
            docs=(ROOT/name).read_text()
            self.assertNotIn('https://raw.githubusercontent.com/pterodaktil02/xgw/release/install.rsc',docs)
            self.assertIn('SHA-512',docs)

    def test_pin_mandatory_and_verified_before_start_or_swap(self):
        for name, mutation, start in (("install.rsc","/file add name=$xgwBase","/container start $ct"),
                                      ("update.rsc","/container add name=$xgwNext","/ip firewall mangle disable $gate")):
            src=(ROOT/name).read_text()
            self.assertLess(src.index(':set xgwReleasePin ""'),src.index(':onerror xgwError'))
            self.assertLess(src.index('Registry image requires'),src.index(mutation))
            for check in ('Unexpected image platform','Unexpected image digest tag','Unexpected image config ID'):
                self.assertLess(src.index(check),src.index(start))
            self.assertIn('("ghcr.io/" . $xgwRepository . "@" . $xgwDigest . ":" . $xgwVersion)',src)
            self.assertIn('($n + 136)',src)
        rollback=(ROOT/'rollback.rsc').read_text()
        self.assertIn(':while ([:typeof $colon] = "num")',rollback)

    def test_public_install_channel_after_release(self):
        workflow=(ROOT/'.github/workflows/release.yml').read_text()
        self.assertIn('fetch-depth: 0',workflow)
        self.assertLess(workflow.index('docker push "ghcr.io/'),workflow.index('python3 release-integrity.py "$GITHUB_REF_NAME"'))
        self.assertLess(workflow.index('python3 release-integrity.py "$GITHUB_REF_NAME"'),workflow.index('gh release create'))
        self.assertIn('imagetools inspect --raw "ghcr.io/$IMAGE_REPO@$digest"',workflow)
        self.assertIn('set -euo pipefail',workflow)
        self.assertLess(workflow.index('gh release create'),workflow.index('git push origin "${GITHUB_SHA}:refs/heads/release"'))
        self.assertNotIn('git push --force',workflow)

    def test_seed_and_bootstrap_are_fail_closed(self):
        src=(ROOT/'install.rsc').read_text()
        match=re.search(r'/file set \[find where name=\$xgwConfig\] contents="(.*)"',src)
        self.assertIsNotNone(match)
        seed=json.loads(match[1].replace(r'\"','"'))
        self.assertEqual(seed['outbounds'],[{'tag':'block','protocol':'blackhole'}])
        self.assertEqual([(n['tag'],n['port']) for n in seed['inbounds']],[('probe-socks',1080),('lan-tproxy',12345)])
        self.assertIn(':local xgwAllow ""',src)
        self.assertNotIn('jump-target=xgw-lan',src)
        self.assertNotIn('new-routing-mark=to-xgw',src)
        for anchor in ('XGW forward drop','XGW inbound drop','XGW bypass PBR','XGW panel bypass PBR'):
            self.assertIn(anchor,src)
        self.assertIn('src-address-list=XGW-MGMT dst-address=$xgwRouterIP',src)
        self.assertIn('/file remove $h',src)
        self.assertIn('XGW_INSTALL_BOOTSTRAP',src)

    def test_management_wan_block_and_source_acl(self):
        src=(ROOT/'install.rsc').read_text()
        self.assertIn('action=drop in-interface-list=$xgwWAN out-interface=bridge-xgw dst-address=172.31.255.2 protocol=tcp dst-port=8443 comment="XGW-PANEL WAN drop"',src)
        self.assertLess(src.index('XGW-PANEL WAN drop'),src.index('XGW WAN allow'))
        for label in ('XGW-PANEL management inbound','XGW-PANEL management return','XGW-PANEL management PBR bypass','XGW-PANEL LAN HTTPS'):
            rule=next(line for line in src.splitlines() if 'comment="'+label+'"' in line and ' add chain=' in line)
            self.assertIn('interface-list=$xgwNotWAN',rule)
            self.assertIn('address-list=XGW-MGMT',rule)
            self.assertNotIn('interface=$xgwLAN',rule)

    def test_update_downloads_before_stopping_and_never_enables_gate(self):
        src=(ROOT/'update.rsc').read_text()
        self.assertIn(':local xgwSource "auto"',src)
        self.assertIn('remote-image=$image check-certificate=yes',src)
        self.assertIn('file=$xgwTar',src)
        self.assertIn('mountlists=$mounts envlists=$envs',src)
        self.assertLess(src.index('remote-image=$image'),src.index('/ip firewall mangle disable $gate'))
        self.assertLess(src.index('/ip firewall mangle disable $gate'),src.index('/container stop $old'))
        self.assertLess(src.index('/container stop $old'),src.index('/container start $next'))
        self.assertNotIn('/ip firewall mangle enable',src)
        self.assertNotIn('/container remove',src)
        self.assertIn('XGW-ROLLBACK-REQUESTED',src)
        self.assertIn('[:len [/ip firewall mangle find where comment="XGW-LAN gate" or jump-target="xgw-lan"]]',src)

    def test_backup_copies_only_after_stop_and_before_start(self):
        src=(ROOT/'update.rsc').read_text()
        self.assertLess(src.index('Upgrade backup already exists'),src.index('/container add name=$xgwNext'))
        copy = src.index('/file copy ($f->".id") name=$target')
        count_check = src.index('Backup inventory count mismatch')
        entry_check = src.index('Backup inventory mismatch|')
        verified = src.index('XGW-BACKUP-VERIFIED')
        marker = src.index('/file add name=$marker')

        self.assertLess(src.index('Old container stop timeout'), copy)
        self.assertLess(copy, count_check)
        self.assertLess(count_check, entry_check)
        self.assertLess(entry_check, verified)
        self.assertLess(verified, marker)
        self.assertNotIn('/file copy [find where name=$src]', src)
        self.assertIn(':foreach f in=[/file print as-value]', src)
        self.assertIn(':set ($items->[:len $items]) $f', src)
        self.assertIn(':set ($copied->[:len $copied]) $f', src)
        self.assertIn('[:pick $n 0 [:len $prefix]] = $prefix', src)
        self.assertIn('[:pick $n 0 [:len $dstPrefix]] = $dstPrefix', src)
        self.assertNotIn(':set items ($items, $f)', src)
        self.assertNotIn(':set copied ($copied, $f)', src)
        self.assertIn('($f->"type") . "|" . ($f->"size")', src)
        self.assertIn('($inventory->$rel) != $expected', src)
        self.assertIn('Backup directory creation stalled', src)
        self.assertIn('XGW-BACKUP-PROGRESS', src)
        self.assertLess(src.index('XGW-BACKUP-OK'),src.index('/container start $next'))
        self.assertIn('config,state',src)
        self.assertIn('Backup marker write failed',src)
        self.assertIn('XGW-ROLLBACK-REQUESTED',src)
        self.assertNotIn('/file remove $backup',src)

    def test_cleanup_accepts_routeros_container_store(self):
        src=(ROOT/'cleanup.rsc').read_text()
        self.assertIn(
            'name=$keepRoot and (type="directory" or type="container store")',
            src
        )

    def test_cleanup_protects_active_and_immediate_previous(self):
        src=(ROOT/'cleanup.rsc').read_text()
        delete=src.index('/container remove $c')
        for guard in ('Current XGW must be running','Immediate previous container missing',
                      'Immediate rollback root invalid','Complete immediate backup required',
                      'Backup does not match immediate rollback','Unexpected old root:',
                      'Shared root:', 'Root overlaps a mount:', '$c != $keepID',
                      'Container status changed; cleanup stopped'):
            self.assertLess(src.index(guard),delete)
        self.assertNotIn('/file remove',src)
        self.assertNotIn('/container stop',src)
        self.assertNotIn('/ip firewall',src)
        self.assertIn('XGW-CLEANUP-ROOT-REMAINS',src)
        self.assertLess(src.index('if ($xgwCheckOnly = true)'),delete)
        self.assertIn('cleanup.rsc',(ROOT/'Dockerfile').read_text())
        self.assertIn('!cleanup.rsc',(ROOT/'.dockerignore').read_text())
        self.assertIn('cleanup.rsc',(ROOT/'.github/workflows/release.yml').read_text())

    def test_rollback_preserves_data_and_never_activates(self):
        src=(ROOT/'rollback.rsc').read_text()
        self.assertLess(src.index('/ip firewall mangle disable $gate'),src.index('/container stop $current'))
        self.assertLess(src.index('/container stop $current'),src.index('/container start $previous'))
        self.assertNotIn('/ip firewall mangle enable',src)
        self.assertNotIn('/container remove',src)

    def test_rollback_recovers_original_container(self):
        src=(ROOT/'rollback.rsc').read_text()
        self.assertIn(':local switching false',src)
        self.assertLess(
            src.index(':set switching true'),
            src.index('/container set $current start-on-boot=no')
        )
        recovery=src.split(':onerror recoveryError in={',1)[1]
        self.assertLess(
            recovery.index('/container stop $previous'),
            recovery.index('/container set $current name=xgw')
        )
        self.assertLess(
            recovery.index('Recovery: previous container not stopped'),
            recovery.index('/container start $current')
        )
        self.assertIn('/container set $current start-on-boot=$boot',recovery)
        self.assertIn('XGW-ROLLBACK-RECOVERED',recovery)
        self.assertIn('XGW-ROLLBACK-RECOVERY-ERROR',recovery)

    def test_rollback_uses_precomputed_container_name(self):
        src=(ROOT/'rollback.rsc').read_text()
        self.assertIn(':set previousName ("xgw-prev-v" . $tag)',src)
        self.assertIn('/container find where name=$previousName',src)
        self.assertNotIn('/container find where name=(',src)

    def test_lifecycle_waits_through_nil_states(self):
        for name, old, target in (("update.rsc", "old", "next"),
                                  ("rollback.rsc", "current", "previous")):
            src=(ROOT/name).read_text()
            for ct in (old,target):
                # Both the normal path and recovery issue exactly one command,
                # only after the appropriate explicit RouterOS flag is true.
                stop=f'[/container get ${ct} stopped] != true)) do={{'
                run=f'[/container get ${ct} running] != true)) do={{'
                pos=src.index(f'/container stop ${ct}')
                self.assertIn(stop,src[:pos].split(':local stopIssued false')[-1])
                self.assertIn(f'($stopIssued = false) && ([/container get ${ct} running] = true)',src[:pos].split(':local stopIssued false')[-1])
                pos=src.index(f'/container start ${ct}')
                self.assertIn(run,src[:pos].split(':local startIssued false')[-1])
                self.assertIn(f'($startIssued = false) && ([/container get ${ct} stopped] = true)',src[:pos].split(':local startIssued false')[-1])
            self.assertIn('after autostart change',src)
            self.assertIn(':for xgwTry from=1 to=10',src)
            self.assertIn('XGW-CONNTRACK-FINAL',src)
            self.assertIn('XGW-CONNTRACK-QUERY-ERROR',src)
            self.assertLess(src.index('XGW-CONNTRACK-FINAL'),src.index(f'/container stop ${old}'))
            self.assertNotIn('/ip firewall mangle enable',src)

    def test_watchdog_nil_and_upgrade_existing_script(self):
        from router_policy import bootstrap_rsc
        self.assertIn(':if ($alive != true) do={',bootstrap_rsc())
        self.assertNotIn(':if ($alive = false) do={',bootstrap_rsc())
        src=(ROOT/'update.rsc').read_text()
        mutation=src.index('/system script set $scriptID source=$watchSource')
        self.assertLess(src.index('/ip firewall mangle disable $gate'),mutation)
        self.assertLess(src.index('Ambiguous XGW watchdog condition'),mutation)
        self.assertLess(mutation,src.index('/container stop $old'))
        self.assertIn('XGW-WATCHDOG-UPDATED',src)
        self.assertNotIn('/system scheduler remove',src)

    def test_retry_journal_and_archive_before_removal(self):
        src=(ROOT/'retry.rsc').read_text()
        journal=src.index('/file set $journalID contents=$record')
        verify=src.index('Retry journal write/verify failed')
        rename=src.index('/file set $backupID name=$archive')
        archive_verified=src.index('XGW-RETRY-ARCHIVE-OK')
        remove=src.index('/container remove $failed')
        finish=src.index('/file remove $journalID')
        self.assertLess(src.index('XGW-RETRY-CHECK-ONLY'),journal)
        self.assertEqual(sorted([journal,verify,rename,archive_verified,remove,finish]),[journal,verify,rename,archive_verified,remove,finish])
        for guard in ('Retry journal image mismatch','Ambiguous retry backup/archive','Archive appeared without a verified journal','Failed root shared with another container','Failed root overlaps a mount','Failed container identity/status changed'):
            self.assertLess(src.index(guard),remove)
        self.assertIn('[$fingerprint $archive $expected] != $digest',src[rename:archive_verified])
        self.assertIn('XGW-RETRY-RESUMED',src)
        self.assertIn('XGW-RETRY-NOTHING-TO-DO',src)
        self.assertIn('Failed container or root remains',src[remove:finish])
        self.assertEqual(src.count('/file remove '),1)
        self.assertEqual(src.count('/container remove '),1)
        self.assertNotIn('/container start ',src)
        self.assertNotIn('/ip firewall ',src)
        self.assertLess((ROOT/'update.rsc').read_text().index('Unfinished retry journal'),(ROOT/'update.rsc').read_text().index('/container add name=$xgwNext'))

if __name__=='__main__': unittest.main()
