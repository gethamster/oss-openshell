# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""Retained-image boundaries: source binding and archive member safety."""
import copy
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('gateway_image', Path(__file__).with_name('gateway_image.py'))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)


def receipt():
    return {'build': {'id': recipe.NATIVE_BUILD, 'state': 'succeeded',
                      'source': {'commit_sha': recipe.BINARY_SOURCE, 'project_id': 'oss-openshell-linux-amd64'},
                      'configuration': {'platform': 'linux/amd64',
                                        'variables': {'OPENSHELL_VERSION': recipe.VERSION}}},
            'result': {'outcome': {'status': 'succeeded', 'artifacts': [
                {'name': name + '-x86_64-unknown-linux-gnu.tar.gz', 'sha256': digest, 'size': size}
                for name, (digest, size) in recipe.ARCHIVES.items()]}}}


class InputTests(unittest.TestCase):
    def test_receipt_rejects_other_source_version_build_or_archive(self):
        recipe.validate_receipt(receipt())
        for mutate in (
            lambda row: row['build']['source'].update(commit_sha='1' * 40),
            lambda row: row['build'].update(id='1' * 64),
            lambda row: row['build']['configuration']['variables'].update(OPENSHELL_VERSION='0.1.11-system.7'),
            lambda row: row['result']['outcome']['artifacts'][0].update(sha256='1' * 64),
            lambda row: row['result']['outcome']['artifacts'].append(row['result']['outcome']['artifacts'][0]),
        ):
            changed = copy.deepcopy(receipt())
            mutate(changed)
            with self.assertRaises(ValueError):
                recipe.validate_receipt(changed)

    def test_only_expected_regular_files_are_extracted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'archive.tar.gz'
            for invalid in ('../escape', '/absolute', 'symlink', 'hardlink', 'duplicate'):
                with self.subTest(invalid=invalid):
                    with tarfile.open(archive, 'w:gz') as output:
                        for name in ('bin/openshell-gateway', 'LICENSE', 'LICENSE-UPSTREAM'):
                            member = tarfile.TarInfo(name)
                            member.size = 4
                            if invalid in ('symlink', 'hardlink') and name.startswith('bin/'):
                                member.type = tarfile.SYMTYPE if invalid == 'symlink' else tarfile.LNKTYPE
                                member.linkname = '/outside'
                                member.size = 0
                            output.addfile(member, io.BytesIO(b'test'))
                        if invalid not in ('symlink', 'hardlink'):
                            member = tarfile.TarInfo('LICENSE' if invalid == 'duplicate' else invalid)
                            member.size = 4
                            output.addfile(member, io.BytesIO(b'test'))
                    destination = root / invalid.replace('/', '_')
                    with self.assertRaises(ValueError):
                        recipe.extract(archive, 'openshell-gateway', destination)
                    self.assertFalse(destination.exists())
            with tarfile.open(archive, 'w:gz') as output:
                for name in ('bin/openshell-gateway', 'LICENSE', 'LICENSE-UPSTREAM'):
                    member = tarfile.TarInfo(name)
                    member.size = 4
                    output.addfile(member, io.BytesIO(b'test'))
            recipe.extract(archive, 'openshell-gateway', root / 'good')
            self.assertEqual((root / 'good/bin/openshell-gateway').read_bytes(), b'test')
            self.assertEqual((root / 'good/bin/openshell-gateway').stat().st_mode & 0o777, 0o755)


if __name__ == '__main__':
    unittest.main()
