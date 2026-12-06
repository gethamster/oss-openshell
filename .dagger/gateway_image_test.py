# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""Retained-image boundaries: source binding and archive member safety."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('gateway_image', Path(__file__).with_name('gateway_image.py'))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)


def receipt():
    return {'build': {'id': 'a' * 64, 'state': 'succeeded',
                      'source': {'commit_sha': 'b' * 40, 'project_id': recipe.PLATFORMS['linux/amd64'][0],
                                 'repository_id': recipe.NATIVE_REPOSITORY},
                      'configuration': {'platform': 'linux/amd64',
                                        'repository_id': recipe.NATIVE_REPOSITORY,
                                        'variables': {'OPENSHELL_VERSION': '0.1.11-system.6'}}},
            'result': {'outcome': {'status': 'succeeded', 'artifacts': [
                {'name': recipe.archive_name(name), 'sha256': 'c' * 64, 'size': 123}
                for name in recipe.BINARIES]}}}


class InputTests(unittest.TestCase):
    def test_digest_supports_build_images_without_file_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'archive'
            for data in (b'', b'archive', b'x' * (3 * 1024 * 1024 + 17)):
                path.write_bytes(data)
                with patch.object(recipe.hashlib, 'file_digest', None, create=True):
                    self.assertEqual(recipe.digest(path), recipe.hashlib.sha256(data).hexdigest())

    def test_receipt_rejects_other_repository_project_platform_or_invalid_binding(self):
        recipe.validate_receipt(receipt())
        for mutate in (
            lambda row: row['build']['source'].update(repository_id='another-repository'),
            lambda row: row['build']['source'].update(project_id='another-project'),
            lambda row: row['build']['source'].update(commit_sha='invalid'),
            lambda row: row['build'].update(id='invalid'),
            lambda row: row['build'].update(state='running'),
            lambda row: row['build']['configuration'].update(platform='linux/arm64'),
            lambda row: row['build']['configuration']['variables'].update(OPENSHELL_VERSION='latest'),
            lambda row: row['result']['outcome']['artifacts'][0].update(sha256='invalid'),
            lambda row: row['result']['outcome']['artifacts'][0].update(size=0),
            lambda row: row['result']['outcome']['artifacts'].pop(),
            lambda row: row['result']['outcome']['artifacts'].append(row['result']['outcome']['artifacts'][0]),
        ):
            changed = copy.deepcopy(receipt())
            mutate(changed)
            with self.assertRaises(ValueError):
                recipe.validate_receipt(changed)

    def test_arm64_receipt_requires_matching_project_and_archive_architecture(self):
        native = receipt()
        native['build']['source']['project_id'] = 'oss-openshell-linux-arm64'
        native['build']['configuration']['platform'] = 'linux/arm64'
        for item in native['result']['outcome']['artifacts']:
            item['name'] = item['name'].replace('x86_64', 'aarch64')
        self.assertEqual(recipe.validate_receipt(native)['platform'], 'linux/arm64')
        native['result']['outcome']['artifacts'][0]['name'] = native['result']['outcome']['artifacts'][0]['name'].replace('aarch64', 'x86_64')
        with self.assertRaises(ValueError):
            recipe.validate_receipt(native)

    def test_elf_machine_and_interpreter_must_match_selected_architecture(self):
        outputs = ['ELF64 AArch64', 'Requesting program interpreter: /lib/ld-linux-aarch64.so.1', '(NEEDED) [libc.so.6]']
        with patch.object(recipe.subprocess, 'check_output', side_effect=outputs):
            self.assertEqual(recipe.elf_details(Path('binary'), platform='linux/arm64')['interpreter'], '/lib/ld-linux-aarch64.so.1')
        with patch.object(recipe.subprocess, 'check_output', side_effect=outputs), self.assertRaises(ValueError):
            recipe.elf_details(Path('binary'), platform='linux/amd64')

    def test_next_release_uses_frozen_receipt_without_recipe_change_and_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, inputs = root / 'source', root / 'inputs'
            artifacts = inputs / 'binaries/artifacts'
            artifacts.mkdir(parents=True)
            (source / 'deploy/docker').mkdir(parents=True)
            (source / 'deploy/docker/Dockerfile.gateway').write_text(
                'ARG GATEWAY_BASE_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:' + '0' * 64 + '\n')
            (source / 'deploy/docker/Dockerfile.supervisor').write_text('ARG SUPERVISOR_BASE_IMAGE=gcr.io/distroless/base-nossl-debian13@sha256:' + '1'*64 + '\nARG SUPERVISOR_RUNTIME_LIBRARIES_IMAGE=gcr.io/distroless/cc-debian13@sha256:' + '2'*64 + '\n')
            (source / 'deploy/docker/Dockerfile.sandbox').write_text('FROM scratch AS sandbox\n')
            for name in ('LICENSE', 'LICENSE-UPSTREAM'):
                (source / name).write_bytes(b'license')
            for release, commit in (('0.1.11-system.6', 'd' * 40), ('0.1.11-system.7', 'e' * 40)):
                native = receipt()
                native['build']['id'] = recipe.hashlib.sha256(release.encode()).hexdigest()
                native['build']['source']['commit_sha'] = commit
                native['build']['configuration']['variables']['OPENSHELL_VERSION'] = release
                for row, binary in zip(native['result']['outcome']['artifacts'], recipe.BINARIES):
                    archive = artifacts / row['name']
                    with tarfile.open(archive, 'w:gz') as output:
                        for name in ('bin/' + binary, 'LICENSE', 'LICENSE-UPSTREAM'):
                            contents = release.encode() if name.startswith('bin/') else b'license'
                            member = tarfile.TarInfo(name)
                            member.size = len(contents)
                            output.addfile(member, io.BytesIO(contents))
                    row.update(sha256=recipe.digest(archive), size=archive.stat().st_size)
                (inputs / 'binaries/receipt.json').write_text(json.dumps(native))
                with patch.object(recipe, 'elf_details', return_value={'interpreter': '/loader', 'needed': []}):
                    recipe.stage(inputs, source, root / release, json.dumps({'commit_sha': 'f' * 40}))
                result = json.loads((root / release / 'gateway-image-inputs.json').read_text())
                self.assertEqual(result['version'], release)
                self.assertEqual(result['binary_source'], commit)
                self.assertEqual(result['native_build_id'], native['build']['id'])
                self.assertEqual(result['native_receipt_sha256'], recipe.digest(inputs / 'binaries/receipt.json'))
                self.assertEqual([row['archive_sha256'] for row in result['binaries']],
                                 [row['sha256'] for row in native['result']['outcome']['artifacts']])
                archive.write_bytes(b'changed')
                with patch.object(recipe, 'elf_details', return_value={}):
                    with self.assertRaisesRegex(ValueError, 'archive bytes differ'):
                        recipe.stage(inputs, source, root / (release + '-corrupt'), json.dumps({'commit_sha': 'f' * 40}))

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
