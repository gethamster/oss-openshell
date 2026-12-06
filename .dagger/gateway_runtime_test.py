# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""Scratch platform correction preserves the Dockerfile filesystem and configuration."""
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
    for name in ['with_rootfs', 'with_user', 'with_workdir', 'with_entrypoint',
                 'with_default_args', 'with_env_variable', 'with_label']:
        getattr(value, name).return_value = value
    return value


class ScratchPlatformTests(unittest.IsolatedAsyncioTestCase):
    async def test_arm_scratch_keeps_exact_filesystem_and_runtime_configuration(self):
        image, bound = container(), container()
        image.platform = AsyncMock(return_value='linux/amd64')
        image.rootfs.return_value = sentinel.scratch_rootfs
        image.user = AsyncMock(return_value='65532:65532')
        image.workdir = AsyncMock(return_value='/')
        image.entrypoint = AsyncMock(return_value=['/openshell-sandbox'])
        image.default_args = AsyncMock(return_value=[])
        image.env_variables = AsyncMock(return_value=[SimpleNamespace(
            name=AsyncMock(return_value='PATH'), value=AsyncMock(return_value='/bin'))])
        image.labels = AsyncMock(return_value=[SimpleNamespace(
            name=AsyncMock(return_value='origin'), value=AsyncMock(return_value='retained'))])
        factory = MagicMock(return_value=bound)
        with patch.object(module, 'dag', SimpleNamespace(container=factory)):
            result = await module.sandbox_platform(image, 'linux/arm64')
        self.assertIs(result, bound)
        factory.assert_called_once_with(platform='linux/arm64')
        bound.with_rootfs.assert_called_once_with(sentinel.scratch_rootfs)
        bound.with_user.assert_called_once_with('65532:65532')
        bound.with_workdir.assert_called_once_with('/')
        bound.with_entrypoint.assert_called_once_with(['/openshell-sandbox'])
        bound.with_default_args.assert_called_once_with([])
        bound.with_env_variable.assert_called_once_with('PATH', '/bin')
        bound.with_label.assert_called_once_with('origin', 'retained')
        image.with_rootfs.assert_not_called()
        image.with_user.assert_not_called()
        bound.with_file.assert_not_called()

    async def test_correct_platform_image_is_retained_unchanged(self):
        for platform in ['linux/amd64', 'linux/arm64']:
            image, factory = container(), MagicMock()
            image.platform = AsyncMock(return_value=platform)
            with patch.object(module, 'dag', SimpleNamespace(container=factory)):
                self.assertIs(await module.sandbox_platform(image, platform), image)
            factory.assert_not_called()

    async def test_platform_read_failure_is_not_hidden(self):
        image = container()
        image.platform = AsyncMock(side_effect=RuntimeError('Image metadata unavailable'))
        with self.assertRaisesRegex(RuntimeError, 'Image metadata unavailable'):
            await module.sandbox_platform(image, 'linux/arm64')


if __name__ == '__main__':
    unittest.main()
