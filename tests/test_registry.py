import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('registry', Path(__file__).resolve().parents[1] / 'scripts/registry.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.data = r.verify_catalog()
        self.entry = copy.deepcopy(self.data['modules'][0]['releases'][0])

    def test_site_offers_each_current_architecture(self):
        releases = []
        for arch, version in [('arm64', '2.0.0'), ('amd64', '2.0.0'), ('amd64', '1.0.0')]:
            entry = copy.deepcopy(self.entry)
            entry['manifest'].update(architecture=arch, version=version)
            entry.update(url=f'https://example.org/{arch}/{version}', sha256=f'hash-{arch}-{version}')
            releases.append(entry)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('catalog.json', 'catalog.sig', 'LICENSE', 'NOTICE'):
                (root / name).touch()
            (root / 'keys').mkdir()
            with patch.object(r, 'ROOT', root):
                r.build_site({'modules': [{'releases': releases}]})
            page = (root / 'site/index.html').read_text()
        for arch in ('amd64', 'arm64'):
            self.assertIn(f'href="https://example.org/{arch}/2.0.0"', page)
            self.assertIn(f'Download {arch}', page)
            self.assertIn(f'hash-{arch}-2.0.0', page)
        self.assertNotIn('https://example.org/amd64/1.0.0', page)

    def test_optional_detailed_description(self):
        m=self.entry['manifest']
        m['longDescription']='Detailed text'
        m['translations']={'ru':{'longDescription':'Подробности'}}
        r.validate_manifest(m)
        for value in ({}, 'x'*16001):
            m['translations']['ru']['longDescription']=value
            with self.assertRaisesRegex(ValueError,'detailed module description'):r.validate_manifest(m)

    def test_member_access_must_be_boolean(self):
        m = self.entry['manifest']
        m['memberAccess'] = True
        r.validate_manifest(m)
        m['memberAccess'] = 'true'
        with self.assertRaisesRegex(ValueError, 'member-access capability'):
            r.validate_manifest(m)

    def test_signed_lifetime(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(r, 'ROOT', Path(folder)), \
                patch.object(r, 'catalog', return_value={'modules': []}), patch.object(r.time, 'time', return_value=1000):
            doc = r.dated_catalog()
            path = r.ROOT / 'catalog.json'
            path.write_bytes(r.canonical(doc))
            self.assertFalse(r.renewal_due())
            with self.assertRaisesRegex(ValueError, 'clock'):
                r.dated_catalog()
            with patch.object(r.time, 'time', return_value=doc['expiresAt'] - r.RENEW_BEFORE):
                self.assertTrue(r.renewal_due())
            for issued, expiry in [(0, 1001), (1301, 1500), (999, 1000), (1000, 1001 + r.LIFETIME), (True, 1300)]:
                path.write_bytes(r.canonical(dict(doc, issuedAt=issued, expiresAt=expiry)))
                with self.assertRaisesRegex(ValueError, 'lifetime'):
                    r.verify_catalog()

    def test_catalog_signature(self):
        self.assertGreaterEqual(len(self.data['modules']), 2)

    def test_manifest_tampering(self):
        self.entry['manifest']['title'] = 'Tampered'
        with self.assertRaisesRegex(ValueError, 'signature'):
            r.validate_entry(self.entry)

    def test_external_download_rejected(self):
        self.entry['url'] = self.entry['url'].replace('github.com/PaNasMs', 'github.com/attacker')
        with self.assertRaisesRegex(ValueError, 'official'):
            r.validate_entry(self.entry)

    def test_traversal_rejected(self):
        self.entry['manifest']['files']['ui/../../secret'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'payload path'):
            r.validate_entry(self.entry)

    def test_duplicate_release_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'entries').mkdir()
            (root / 'keys').symlink_to(r.ROOT / 'keys', target_is_directory=True)
            for name in ('one', 'two'):
                (root / 'entries' / (name + '.json')).write_text(json.dumps(self.entry))
            with patch.object(r, 'ROOT', root), self.assertRaisesRegex(ValueError, 'Duplicate'):
                r.catalog()

    def test_unknown_key_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Unknown signing key'):
            r.verify_signature(b'data', bytes(64), 'unknown')

    def test_catalog_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ('entries', 'keys'):
                (root / name).symlink_to(r.ROOT / name, target_is_directory=True)
            (root / 'catalog.json').write_bytes(r.canonical(self.data) + b' ')
            (root / 'catalog.sig').write_bytes((r.ROOT / 'catalog.sig').read_bytes())
            with patch.object(r, 'ROOT', root), self.assertRaisesRegex(ValueError, 'Rebuild'):
                r.verify_catalog()


if __name__ == '__main__':
    unittest.main()
