from pathlib import Path
import unittest

ROOT=Path(__file__).parent.parent


class LicensePackagingTests(unittest.TestCase):
    def test_notices_shipped_in_image_and_archive(self):
        docker=(ROOT/'Dockerfile').read_text()
        ignore=(ROOT/'.dockerignore').read_text().splitlines()
        workflow=(ROOT/'.github/workflows/release.yml').read_text()
        self.assertIn('COPY LICENSE THIRD_PARTY_NOTICES.md /usr/local/share/xgw/',docker)
        self.assertIn('COPY licenses/ /usr/local/share/xgw/licenses/',docker)
        for name in ('LICENSE','THIRD_PARTY_NOTICES.md','licenses/','licenses/**'):
            self.assertIn('!'+name,ignore)
        for name in ('LICENSE','THIRD_PARTY_NOTICES.md','PROVENANCE.md','licenses'):
            self.assertIn(name,workflow.split('python3 -m zipfile -c',1)[1].split('python3 -m zipfile -t',1)[0])
        self.assertIn('Mozilla Public License', (ROOT/'licenses/MPL-2.0.txt').read_text())

    def test_collect_bundled_component_evidence(self):
        docker=(ROOT/'Dockerfile').read_text()
        smoke=(ROOT/'test-image.sh').read_text()
        for name in ('Go-LICENSE.txt','Go-PATENTS.txt','go-version.txt','alpine-packages.txt','bundled-geo.sha256'):
            self.assertIn(name,docker)
            self.assertIn(name,smoke)
        self.assertIn('sha256sum /usr/local/share/xray/geoip.dat /usr/local/share/xray/geosite.dat',docker)
        self.assertIn('sha256sum -c /usr/local/share/xgw/licenses/bundled-geo.sha256',smoke)


if __name__=='__main__': unittest.main()
