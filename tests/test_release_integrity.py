import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from release_check import (VERSION, SCRIPT_NAMES, MAX_SCRIPT, fetch_command, parse_manifest,
                           select_release, rollback_command, cleanup_command, ReleaseRedirect)

ROOT=Path(__file__).parent.parent
LOCAL_ID="sha256:"+"c"*64
REGISTRY_MANIFEST=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":LOCAL_ID},"layers":[{"digest":"sha256:"+"d"*64}]}).encode()
DIGEST="sha256:"+hashlib.sha256(REGISTRY_MANIFEST).hexdigest()
PIN={"image_digest":DIGEST,"image_id":LOCAL_ID[7:]}
spec=importlib.util.spec_from_file_location('release_integrity',ROOT/'release-integrity.py')
release_integrity=importlib.util.module_from_spec(spec);spec.loader.exec_module(release_integrity)


class IntegrityTests(unittest.TestCase):
    def test_full_size_and_sha512_precede_import(self):
        cmd=fetch_command('v1.2.3','install.rsc','a'*128,123,**PIN)
        for check in ('/file get $f size','[:len $payload]','transform=sha512','RSC SHA512 mismatch','XGW-RSC-SHA512-OK'):
            self.assertLess(cmd.index(check),cmd.index('/import file-name='))
        handoff=':set xgwReleasePin "1.2.3@'+DIGEST+'@'+LOCAL_ID[7:]+'"'
        self.assertLess(cmd.index("transform=sha512"),cmd.index(handoff))
        self.assertLess(cmd.index(handoff),cmd.index("/import file-name="))
        self.assertIn(':set xgwReleasePin ""; :put ("XGW-FETCH-ERROR|',cmd)
        self.assertIn('!= 123',cmd)
        self.assertIn('"'+('a'*128)+'"',cmd)
        for bad in (None, '', 'f'*64, 'A'*128, '"'*128, 'z'*128):
            with self.assertRaises(ValueError):fetch_command('v1.2.3','update.rsc',bad,123,**PIN)
        for bad in (0,-1,MAX_SCRIPT+1,True,'123'):
            with self.assertRaises(ValueError):fetch_command('v1.2.3','update.rsc','a'*128,bad,**PIN)
        with self.assertRaises(ValueError):fetch_command('v1.2.3','../x.rsc','a'*128,123)

    def test_release_artifacts_match_exact_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for name in SCRIPT_NAMES:(root/name).write_bytes(b'\x00\r\n'+name.encode())
            tar=root/f'xgw-{VERSION}-arm64.tar';tar.write_bytes(b'TAR fixture')
            release_integrity.generate(root,'v'+VERSION,DIGEST,LOCAL_ID,REGISTRY_MANIFEST)
            manifest=parse_manifest((root/'release-integrity.json').read_bytes(),'v'+VERSION)
            notes=(root/'release-notes.md').read_text()
            for name,meta in manifest['scripts'].items():
                self.assertEqual(meta['sha512'],hashlib.sha512((root/name).read_bytes()).hexdigest())
                self.assertEqual(meta['size'],(root/name).stat().st_size)
                self.assertIn(fetch_command('v'+VERSION,name,**meta,**PIN),notes)
            for line in (root/'SHA512SUMS').read_text().splitlines():
                digest,name=line.split('  ');self.assertEqual(digest,hashlib.sha512((root/name).read_bytes()).hexdigest())
            with self.assertRaises(ValueError):release_integrity.generate(root,'v9.9.9',DIGEST,LOCAL_ID,REGISTRY_MANIFEST)

    def test_fail_closed_missing_digest_or_size(self):
        tag='v99.1.1';manifest={'schema':2,'tag':tag,**PIN,'scripts':{name:{'sha512':'b'*128,'size':222} for name in SCRIPT_NAMES}}
        raw=json.dumps(manifest).encode()
        update={'name':'update.rsc','size':222}
        entry={'name':'release-integrity.json','size':len(raw),'digest':'sha256:'+hashlib.sha256(raw).hexdigest()}
        row={'draft':False,'tag_name':tag,'assets':[update,entry,{'name':'xgw-99.1.1-arm64-install.zip'}]}
        self.assertIn(DIGEST,select_release([row],lambda t:raw)['command'])
        for key,bad in [('schema',1),('image_digest',None),('image_digest','sha256:'+'x'*64),('image_id','c'*63),('image_id','"'+('c'*63))]:
            broken=json.dumps({**manifest,key:bad}).encode()
            broken_entry={**entry,'size':len(broken),'digest':'sha256:'+hashlib.sha256(broken).hexdigest()}
            self.assertIsNone(select_release([{**row,'assets':[update,broken_entry,row['assets'][2]]}],lambda t:broken)['command'])
        for key,bad in [('digest',None),('digest','sha256:'+'1'*64),('size',2)]:
            before=entry[key];entry[key]=bad
            self.assertIsNone(select_release([row],lambda t:raw)['command']);entry[key]=before
        update['size']=3
        self.assertIsNone(select_release([row],lambda t:raw)['command'])

    def test_retry_manifest_compatibility_and_verified_command(self):
        tag='v1.2.3'
        scripts={name:{'sha512':'b'*128,'size':222} for name in SCRIPT_NAMES}
        manifest={'schema':2,'tag':tag,**PIN,'scripts':scripts}
        for names in (SCRIPT_NAMES[:3],SCRIPT_NAMES[:4],SCRIPT_NAMES):
            data=json.dumps({**manifest,'scripts':{name:scripts[name] for name in names}}).encode()
            self.assertEqual(set(parse_manifest(data,tag)['scripts']),set(names))
        for bad in (None,[],{'retry.rsc':scripts['retry.rsc']}, {**scripts,'unknown.rsc':scripts['retry.rsc']}, {**scripts,'retry.rsc':{'sha512':'bad','size':222}}):
            with self.assertRaises(ValueError):
                parse_manifest(json.dumps({**manifest,'scripts':bad}).encode(),tag)
        command=fetch_command(tag,'retry.rsc',**scripts['retry.rsc'])
        self.assertIn('/v1.2.3/retry.rsc',command)
        self.assertLess(command.index('transform=sha512'),command.index('/import file-name='))
        self.assertNotIn('xgwReleasePin',command)
        workflow=(ROOT/'.github/workflows/release.yml').read_text()
        self.assertEqual(workflow.count('install.rsc update.rsc rollback.rsc cleanup.rsc retry.rsc'),3)

    def test_rollback_hash_from_local_image(self):
        data=(ROOT/'rollback.rsc').read_bytes()
        cmd=rollback_command();self.assertIn(hashlib.sha512(data).hexdigest(),cmd);self.assertNotIn('xgwReleasePin',cmd)
        with patch('release_check.Path.read_bytes',side_effect=OSError):self.assertIsNone(rollback_command())

    def test_cleanup_hash_from_local_image(self):
        data=(ROOT/'cleanup.rsc').read_bytes()
        cmd=cleanup_command()
        self.assertIn(hashlib.sha512(data).hexdigest(),cmd)
        self.assertIn('cleanup.rsc',cmd)
        self.assertNotIn('xgwReleasePin',cmd)
        with patch('release_check.Path.read_bytes',side_effect=OSError):self.assertIsNone(cleanup_command())

    def test_missing_image_pin_prevents_registry_command(self):
        for name in ('install.rsc','update.rsc'):
            with self.assertRaises(ValueError):fetch_command('v1.2.3',name,'a'*128,123)

    def test_push_digest_not_mutable_tag_lookup(self):
        line=f"{VERSION}: digest: {DIGEST} size: 1337"
        self.assertEqual(release_integrity.push_digest("pushing layer\n"+line+"\n",VERSION),DIGEST)
        for log in ("",line+"\n"+line,line.replace(VERSION+":","latest:"),line.replace(DIGEST,"sha256:invalid")):
            with self.assertRaises(ValueError):release_integrity.push_digest(log,VERSION)

    def test_manifest_bytes_and_config_id(self):
        verify=release_integrity.verify_image_manifest
        self.assertEqual(verify(REGISTRY_MANIFEST,DIGEST,LOCAL_ID),LOCAL_ID[7:])
        self.assertEqual(verify(REGISTRY_MANIFEST+b"\n",DIGEST,LOCAL_ID),LOCAL_ID[7:])
        for data,digest,image_id in ((REGISTRY_MANIFEST+b" ",DIGEST,LOCAL_ID),
                                     (REGISTRY_MANIFEST,"sha256:"+"b"*64,LOCAL_ID),
                                     (REGISTRY_MANIFEST,DIGEST,"sha256:"+"e"*64)):
            with self.assertRaises(ValueError):verify(data,digest,image_id)
        index=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}).encode()
        with self.assertRaises(ValueError):verify(index,"sha256:"+hashlib.sha256(index).hexdigest(),LOCAL_ID)

    def test_redirect_no_http_or_untrusted_hosts(self):
        for url in ('http://github.com/x','https://evil.example/x','https://user@github.com/x','https://github.com:444/x'):
            with self.assertRaises(ValueError):ReleaseRedirect().redirect_request(None,None,302,'',{},url)
