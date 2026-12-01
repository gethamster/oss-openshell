# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast Ltd. (Hamster)
# SPDX-License-Identifier: Apache-2.0

"""Use the repository's locked Nix release toolchain on Foundry."""
import json
from typing import Annotated

import dagger
from dagger import DefaultPath, dag, function, object_type

UBUNTU = 'ubuntu@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11'
NIX = 'nixos/nix@sha256:29fc5fe207f159ceb0143c25c19c774062fee02ce5eda118f3067547b3054894'


@object_type
class OpenshellBuild:
    def container(self, source, platform, variables):
        if platform not in {'linux/amd64', 'linux/arm64'}:
            raise ValueError('macOS uses the enrolled native Nix worker')
        values = json.loads(variables)
        if set(values) != {'OPENSHELL_VERSION'}:
            raise ValueError('Select the exact OpenShell release version')
        runtime = dag.container(platform=dagger.Platform(platform)).from_(UBUNTU)
        # The locked GNU linker emits conventional Linux interpreter paths,
        # including for Cargo's host build scripts. Nix alone lacks those paths.
        base = (dag.container(platform=dagger.Platform(platform)).from_(NIX)
                .with_directory('/lib', runtime.directory('/lib')))
        if platform == 'linux/amd64':
            base = base.with_directory('/lib64', runtime.directory('/lib64'))
        # Nix builds the development shell and its wrappers locally when the
        # store cache does not hold them, and loads a syscall filter to do so.
        # A managed build worker does not let a guest install one ("unable to
        # load seccomp BPF program"), on either architecture; the worker
        # supplies the isolation boundary for the build environment.
        nix_config = 'experimental-features = nix-command flakes\nsandbox = false\nfilter-syscalls = false\n'
        return (base.with_mounted_cache('/nix', dag.cache_volume('openshell-nix-' + platform),
                                        source=base.directory('/nix'))
                .with_mounted_cache('/cargo', dag.cache_volume('openshell-cargo'))
                .with_mounted_cache('/target', dag.cache_volume('openshell-target-' + platform))
                .with_env_variable('CARGO_HOME', '/cargo').with_env_variable('CARGO_TARGET_DIR', '/target')
                .with_env_variable('CARGO_INCREMENTAL', '1')
                .with_env_variable('OPENSHELL_VERSION', values['OPENSHELL_VERSION'])
                .with_env_variable('NIX_CONFIG', nix_config)
                .with_directory('/source', source, exclude=['.git', 'target', 'dist-native'])
                .with_workdir('/source'))

    @function
    async def test(self, platform: str, source: Annotated[dagger.Directory, DefaultPath('/')], variables: str = '{}') -> str:
        return await self.container(source, platform, variables).with_exec([
            'nix', 'develop', '.#release', '--profile', '.nix-release-profile',
            '--no-write-lock-file', '--accept-flake-config',
            '-c', 'uv', 'run', '--no-project', '--python', 'python3', 'python', '.dagger/release.py', 'test']).stdout()

    @function
    def build(self, platform: str, source: Annotated[dagger.Directory, DefaultPath('/')], variables: str = '{}') -> dagger.Directory:
        return self.container(source, platform, variables).with_exec([
            'nix', 'develop', '.#release', '--profile', '.nix-release-profile',
            '--no-write-lock-file', '--accept-flake-config',
            '-c', 'uv', 'run', '--no-project', '--python', 'python3', 'python', '.dagger/release.py', 'build']).directory('/source/dist-native')
