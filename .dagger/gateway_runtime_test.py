# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""ARM scratch probes preserve the exported filesystem and nonroot identity."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch, sentinel

spec = importlib.util.spec_from_file_location(
    'gateway_runtime', Path(__file__).parent / 'src/openshell_build/gateway_image.py')
module = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {'dagger': SimpleNamespace(dag=None, Platform=str)}):
    spec.loader.exec_module(module)


def container():
    value = MagicMock()
    for name in ['from_', 'with_exec', 'with_rootfs', 'with_file', 'with_user']:
        getattr(value, name).return_value = value
    value.stdout = AsyncMock(return_value='openshell-sandbox 0.1.11-system.17\n')
    return value


class ScratchVersionTests(unittest.IsolatedAsyncioTestCase):
    async def test_arm_probe_executes_on_exact_rootfs_and_uid_without_changing_image(self):
        image, emulator, probe = container(), container(), container()
        image.rootfs.return_value = sentinel.scratch_rootfs
        image.user = AsyncMock(return_value='65532:65532')
        factory = MagicMock(side_effect=[emulator, probe])
        with patch.object(module, 'dag', SimpleNamespace(container=factory)):
            result = await module.version_output(image, 'linux/arm64', 'sandbox', '/openshell-sandbox')
        self.assertEqual(result, 'openshell-sandbox 0.1.11-system.17\n')
        self.assertEqual([call.kwargs['platform'] for call in factory.call_args_list], ['linux/amd64'] * 2)
        probe.with_rootfs.assert_called_once_with(sentinel.scratch_rootfs)
        probe.with_user.assert_called_once_with('65532:65532')
        probe.with_exec.assert_called_once_with(['/.openshell-version-qemu', '/openshell-sandbox', '--version'])
        image.with_exec.assert_not_called()
        image.with_file.assert_not_called()
        image.with_rootfs.assert_not_called()

    async def test_native_and_gnu_probes_keep_direct_execution(self):
        for platform, kind in [('linux/amd64', 'sandbox'), ('linux/arm64', 'gateway')]:
            image, factory = container(), MagicMock()
            with patch.object(module, 'dag', SimpleNamespace(container=factory)):
                await module.version_output(image, platform, kind, '/binary')
            image.with_exec.assert_called_once_with(['/binary', '--version'])
            factory.assert_not_called()

    async def test_emulation_failure_still_fails_the_required_probe(self):
        image, emulator, probe = container(), container(), container()
        image.user = AsyncMock(return_value='65532:65532')
        probe.stdout.side_effect = RuntimeError('ARM execution failed')
        with patch.object(module, 'dag', SimpleNamespace(container=MagicMock(side_effect=[emulator, probe]))):
            with self.assertRaisesRegex(RuntimeError, 'ARM execution failed'):
                await module.version_output(image, 'linux/arm64', 'sandbox', '/openshell-sandbox')


if __name__ == '__main__':
    unittest.main()
