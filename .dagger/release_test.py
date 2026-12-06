# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0

"""The release stamp must not resolve or change external dependencies."""
import importlib.util
import io
import subprocess
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('recipe', Path(__file__).with_name('release.py'))
recipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recipe)


class VersionTests(unittest.TestCase):
    def test_stamp_preserves_external_pins_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, OPENSHELL_VERSION='0.1.11-system.3'):
            before = Path.cwd()
            try:
                os.chdir(temporary)
                Path('crates/cli').mkdir(parents=True)
                Path('Cargo.toml').write_text('[workspace]\nmembers = ["crates/*"]\n[workspace.package]\nversion = "0.0.0"\n')
                Path('crates/cli/Cargo.toml').write_text('[package]\nname = "openshell-cli"\nversion.workspace = true\n')
                external = '\nname = "dependency"\nversion = "0.0.0"\nsource = "registry+https://example.invalid"\nchecksum = "pinned"\n'
                Path('Cargo.lock').write_text('version = 4\n[[package]]\nname = "openshell-cli"\nversion = "0.0.0"\n[[package]]' + external)
                recipe.prepare()
                once = Path('Cargo.lock').read_bytes()
                recipe.prepare()
                self.assertEqual(Path('Cargo.lock').read_bytes(), once)
                self.assertIn(external.encode(), once)
                self.assertIn(b'version = "0.1.11-system.3"', once)
                self.assertEqual(os.environ['OPENSHELL_IMAGE_TAG'], '0.1.11')
            finally:
                os.chdir(before)


class RuntimeArtifactTests(unittest.TestCase):
    def test_arm_target_and_runner_are_explicit_on_an_amd64_worker(self):
        with patch.object(recipe.platform, 'machine', return_value='x86_64'), \
             patch.object(recipe.platform, 'system', return_value='Linux'), \
             patch.dict(os.environ, OPENSHELL_BUILD_PLATFORM='linux/arm64'):
            self.assertEqual(recipe.target_pair(), ('aarch64-unknown-linux-musl', 'aarch64-unknown-linux-gnu'))
            with patch.dict(os.environ, clear=True), self.assertRaises(ValueError):
                recipe.binary_command(Path('gateway'), 'aarch64-unknown-linux-gnu')
            with patch.dict(os.environ, CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='qemu-aarch64 -L /arm64'):
                self.assertEqual(recipe.binary_command(Path('gateway'), 'aarch64-unknown-linux-gnu')[:3],
                                 ['qemu-aarch64', '-L', '/arm64'])

    def test_arm_archive_refuses_an_amd64_elf(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / 'gateway'
            header = bytearray(b'\x7fELF\x02\x01' + b'\0' * 14)
            header[18:20] = (62).to_bytes(2, 'little')
            binary.write_bytes(header)
            with self.assertRaises(ValueError):
                recipe.verify_elf(binary, 'aarch64-unknown-linux-gnu')
            header[18:20] = (183).to_bytes(2, 'little')
            binary.write_bytes(header)
            recipe.verify_elf(binary, 'aarch64-unknown-linux-gnu')

    def test_linux_releases_include_both_sides_of_session_verification(self):
        for arch in ('x86_64', 'aarch64'):
            musl, gnu = arch + '-unknown-linux-musl', arch + '-unknown-linux-gnu'
            binaries = {binary: target for _, binary, target in recipe.binary_plan(musl, gnu)}
            self.assertEqual(binaries['openshell-sandbox'], musl)
            self.assertEqual(binaries['openshell-supervisor'], gnu)
            self.assertEqual(binaries['openshell-gateway'], gnu)
        darwin = 'aarch64-apple-darwin'
        self.assertFalse({'openshell-sandbox', 'openshell-supervisor'} &
                         {binary for _, binary, _ in recipe.binary_plan(darwin, darwin)})


class DiagnosticTests(unittest.TestCase):
    def test_failed_check_keeps_the_compiler_output(self):
        result = subprocess.CompletedProcess(['cargo', 'test'], 101, stdout='specific compiler failure\n')
        output = io.StringIO()
        with patch.object(recipe.subprocess, 'run', return_value=result), patch('sys.stdout', output), \
             patch.object(recipe.platform, 'machine', return_value='x86_64'):
            with self.assertRaises(subprocess.CalledProcessError):
                recipe.test('x86_64-unknown-linux-gnu')
        self.assertIn('specific compiler failure', output.getvalue())


if __name__ == '__main__':
    unittest.main()
