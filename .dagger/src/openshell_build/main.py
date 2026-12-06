# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0

"""Use the repository's locked Nix release toolchain on Foundry."""
import json
import tomllib
from typing import Annotated

import dagger
from dagger import DefaultPath, dag, function, object_type
from . import gateway_image

UBUNTU = 'ubuntu@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11'
NIX = 'nixos/nix@sha256:29fc5fe207f159ceb0143c25c19c774062fee02ce5eda118f3067547b3054894'
# The cache volumes persist between builds of one project and branch (dagger.json
# declares the guard). Every cargo run holds scripts/cache-guard.sh's lock on the
# Cargo home, stamps the source newer than any cached output (Git checkouts carry
# a 1970 mtime, which would make cargo reuse the previous commit's crates) and
# keeps each volume under its bound. The target holds the CLI's musl and the
# gateway's GNU builds with incremental state, so it gets more room. Targets are
# keyed by platform, toolchain and profile. scripts/cache-guard-test.sh shows the
# stale build and the guard:
#   docker run --rm -v "$PWD/scripts:/scripts:ro" rust:1.98.0-bookworm sh /scripts/cache-guard-test.sh
CACHE_LOCK = '/cargo/.cache-guard.lock'
CACHE_BOUNDS = ['--bound', '/cargo', '12', '--bound', '/target', '60']
# The binaries .dagger/release.py ships, each with the target it builds for.
SHIPPED = [('openshell', 'musl'), ('openshell-gateway', 'gnu'),
           ('openshell-driver-docker', 'gnu'), ('openshell-driver-podman', 'gnu'),
           ('openshell-supervisor', 'gnu'), ('openshell-sandbox', 'musl')]
MACHINES = {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64'}


@object_type
class OpenshellBuild:
    async def container(self, source, platform, variables):
        if platform not in {'linux/amd64', 'linux/arm64'}:
            raise ValueError('macOS uses the enrolled native Nix worker')
        values = json.loads(variables)
        if set(values) != {'OPENSHELL_VERSION'}:
            raise ValueError('Select the exact OpenShell release version')
        # Compile on native AMD64. Both Mold and bfd crashed when the compiler's
        # host build scripts were linked inside an emulated ARM64 container.
        build_platform = 'linux/amd64'
        runtime = dag.container(platform=dagger.Platform(build_platform)).from_(UBUNTU)
        # The locked GNU linker emits conventional Linux interpreter paths,
        # including for Cargo's host build scripts. Nix alone lacks those paths.
        base = (dag.container(platform=dagger.Platform(build_platform)).from_(NIX)
                .with_directory('/lib', runtime.directory('/lib'))
                .with_directory('/lib64', runtime.directory('/lib64')))
        if platform == 'linux/arm64':
            arm_runtime = dag.container(platform=dagger.Platform(platform)).from_(UBUNTU)
            base = (base.with_directory('/arm64', arm_runtime.directory('/'))
                    # The pinned Nix image has no NSS policy. Both host and ARM
                    # execution use local hosts before the execution DNS server.
                    .with_new_file('/etc/nsswitch.conf', contents='hosts: files dns\n')
                    .with_env_variable('CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER', 'qemu-aarch64 -L /arm64')
                    .with_env_variable('CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER', 'qemu-aarch64 -L /arm64'))
        # Nix builds the development shell and its wrappers locally when the
        # store cache does not hold them, and loads a syscall filter to do so.
        # A managed build worker does not let a guest install one ("unable to
        # load seccomp BPF program"), on either architecture; the worker
        # supplies the isolation boundary for the build environment.
        nix_config = 'experimental-features = nix-command flakes\nsandbox = false\nfilter-syscalls = false\n'
        toolchain = tomllib.loads(await source.file('rust-toolchain.toml').contents())['toolchain']['channel']
        return (base.with_mounted_cache('/nix', dag.cache_volume('openshell-nix-' + build_platform),
                                        source=base.directory('/nix'))
                # The cache guard needs flock, which the Nix image lacks; Ubuntu's
                # runs on the /lib copied above.
                .with_file('/usr/local/bin/flock', runtime.file('/usr/bin/flock'))
                .with_env_variable('PATH', '${PATH}:/usr/local/bin', expand=True)
                .with_mounted_cache('/cargo', dag.cache_volume('openshell-cargo'))
                .with_mounted_cache('/target', dag.cache_volume(
                    f"openshell-target-{platform.replace('/', '-')}{'-from-amd64' if platform == 'linux/arm64' else ''}-{toolchain}-release"))
                .with_env_variable('CARGO_HOME', '/cargo').with_env_variable('CARGO_TARGET_DIR', '/target')
                .with_env_variable('CARGO_INCREMENTAL', '1')
                .with_env_variable('OPENSHELL_VERSION', values['OPENSHELL_VERSION'])
                .with_env_variable('OPENSHELL_BUILD_PLATFORM', platform)
                .with_env_variable('OPENSHELL_RELEASE_SHELL', 'release-arm64' if platform == 'linux/arm64' else 'release')
                .with_env_variable('NIX_CONFIG', nix_config)
                .with_directory('/source', source, exclude=['.git', 'target', 'dist-native'])
                .with_workdir('/source'))

    @staticmethod
    def guarded(phase, *fresh):
        """The release phase under the cache guard; each FRESH file must come from this run."""
        checks = [arg for path in fresh for arg in ('--fresh', path)]
        return ['sh', 'scripts/cache-guard.sh', '--lock', CACHE_LOCK, *CACHE_BOUNDS, *checks, '--',
                'sh', '-ec', 'if [ "$OPENSHELL_BUILD_PLATFORM" = linux/arm64 ]; then '
                'for name in hosts resolv.conf nsswitch.conf; do '
                'cp -L --remove-destination "/etc/$name" "/arm64/etc/$name"; done; fi; '
                'exec nix develop ".#$OPENSHELL_RELEASE_SHELL" --profile .nix-release-profile '
                '--no-write-lock-file --accept-flake-config -c uv run --no-project --python python3 python .dagger/release.py "$1"',
                'release', phase]

    @function
    async def test(self, platform: str, source: Annotated[dagger.Directory, DefaultPath('/')], variables: str = '{}') -> str:
        container = await self.container(source, platform, variables)
        return await container.with_exec(self.guarded('test')).stdout()

    @function
    async def build(self, platform: str, source: Annotated[dagger.Directory, DefaultPath('/')], variables: str = '{}') -> dagger.Directory:
        container = await self.container(source, platform, variables)
        shipped = [f'/target/{MACHINES[platform]}-unknown-linux-{libc}/release/{binary}' for binary, libc in SHIPPED]
        return container.with_exec(self.guarded('build', *shipped)).directory('/source/dist-native')

    @function
    async def build_gateway_image(self, platform: str, source_identity: str,
                                  artifact_inputs: dagger.Directory,
                                  source: Annotated[dagger.Directory, DefaultPath('/')]) -> dagger.Directory:
        """Package the exact retained GNU gateway and drivers without recompilation."""
        return await gateway_image.build(source, platform, source_identity, artifact_inputs)

    @function
    async def test_gateway_image(self, platform: str, source_identity: str,
                                 artifact_inputs: dagger.Directory,
                                 source: Annotated[dagger.Directory, DefaultPath('/')]) -> str:
        output = await gateway_image.build(source, platform, source_identity, artifact_inputs)
        return await output.file('gateway-image-receipt.json').contents()

    @function
    async def publish_image(self, platform: str, artifacts: dagger.Directory, execution: str,
                            registry_token: dagger.Secret, secret_versions: str,
                            variables: str) -> str:
        """Publish only the retained OCI archive checked by its managed build."""
        return await gateway_image.publish(platform, artifacts, execution, registry_token,
                                           secret_versions, variables)
