# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0

#!/usr/bin/env python3
"""Run the existing auditable federation release checks and package retained binaries."""
import gzip
import json
import os
from pathlib import Path
import platform
import re
import shlex
import struct
import subprocess
import sys
import tarfile
import tomllib


def run(arguments):
    subprocess.run(arguments, check=True)


def target_pair():
    machine = {'arm64': 'aarch64', 'aarch64': 'aarch64', 'x86_64': 'x86_64'}.get(platform.machine())
    requested = os.environ.get('OPENSHELL_BUILD_PLATFORM')
    if requested:
        targets = {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64'}
        if platform.system() != 'Linux' or requested not in targets:
            raise ValueError('Unsupported release target')
        machine = targets[requested]
    if platform.system() == 'Darwin' and machine == 'aarch64':
        return 'aarch64-apple-darwin', 'aarch64-apple-darwin'
    if platform.system() == 'Linux' and machine:
        return machine + '-unknown-linux-musl', machine + '-unknown-linux-gnu'
    raise ValueError('Unsupported release worker')


def binary_command(path, target):
    runner = shlex.split(os.environ.get('CARGO_TARGET_' + target.upper().replace('-', '_') + '_RUNNER', ''))
    host = {'arm64': 'aarch64', 'aarch64': 'aarch64', 'x86_64': 'x86_64'}.get(platform.machine())
    if target.split('-')[0] != host and not runner:
        raise ValueError('Cross-compiled binaries require an explicit target runner')
    return [*runner, str(path.resolve())]


def verify_elf(path, target):
    if '-unknown-linux-' not in target:
        return
    with path.open('rb') as stream:
        header = stream.read(20)
    expected = {'aarch64': 183, 'x86_64': 62}[target.split('-')[0]]
    if len(header) != 20 or header[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', header, 18)[0] != expected:
        raise ValueError('Built ELF architecture differs from its selected target')


def prepare():
    version = os.environ.get('OPENSHELL_VERSION', '')
    # A System release is named after the upstream version it is based on.
    base = re.fullmatch(r'(0\.1\.(?:0|[1-9][0-9]*))-system\.[1-9][0-9]*', version)
    if not base:
        raise ValueError('Select an exact System federation release version')
    manifest = Path('Cargo.toml')
    text = manifest.read_text()
    pattern = r'(?m)^version = "(?:0\.0\.0|' + re.escape(version) + r')"$'
    text, count = re.subn(pattern, 'version = "' + version + '"', text)
    if count != 1:
        raise ValueError('Workspace version does not match the release input')
    manifest.write_text(text)
    # Keep every external dependency pinned while mirroring the version stamp
    # into local workspace entries, so Cargo can retain --locked builds.
    workspace = tomllib.loads(text)['workspace']
    packages = set()
    for member in workspace['members']:
        for package_manifest in Path('.').glob(member + '/Cargo.toml'):
            package = tomllib.loads(package_manifest.read_text())['package']
            if isinstance(package.get('version'), dict) and package['version'].get('workspace') is True:
                packages.add(package['name'])
    lock = Path('Cargo.lock')
    blocks = lock.read_text().split('[[package]]')
    for index, block in enumerate(blocks[1:], 1):
        entry = tomllib.loads('[[package]]' + block)['package'][0]
        if entry['name'] in packages and 'source' not in entry:
            if entry['version'] not in ('0.0.0', version):
                raise ValueError('Workspace lock version differs from release input')
            blocks[index] = re.sub(r'(?m)^version = ".*"$', 'version = "' + version + '"', block, count=1)
    lock.write_text('[[package]]'.join(blocks))
    # The compiled default supervisor image tag follows the upstream base unless
    # the release names one explicitly.
    image_tag = os.environ.get('OPENSHELL_SUPERVISOR_IMAGE_TAG') or base.group(1)
    os.environ.update(GIT_DIR='/nonexistent', OPENSHELL_IMAGE_TAG=image_tag)
    return version


def test(gateway):
    binary_command(Path('target-test'), gateway)  # Refuse an unconfigured cross execution.
    if os.environ.get('OPENSHELL_BUILD_PLATFORM') == 'linux/arm64':
        getent = binary_command(Path('/arm64/usr/bin/getent'), gateway)
        for lookup, address in [('ahostsv4', '127.0.0.1'), ('hosts', '::1')]:
            resolved = subprocess.check_output([*getent, lookup, 'localhost'], text=True)
            if address not in [line.split()[0] for line in resolved.splitlines()]:
                raise ValueError('ARM runtime cannot resolve localhost: ' + address)
        print('ARM runtime resolver: localhost IPv4 and IPv6 passed', flush=True)
    checked = subprocess.run(['cargo', 'test', '--locked', '--release', '--target', gateway,
                              '-p', 'openshell-server', '--lib', 'auth::oidc::federation::tests'],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    print(checked.stdout, end='')
    checked.check_returncode()
    if not re.search(r'test result: ok\. [1-9][0-9]* passed; 0 failed;', checked.stdout):
        raise ValueError('Federation contract tests did not execute')
    common = ['cargo', 'nextest', 'run', '--locked', '--release', '--profile', 'ci', '--target', gateway,
              '--lib', '--color', 'never', '--no-tests=fail']
    run([*common, '-p', 'openshell-driver-db-credstore'])
    run([*common, '-p', 'openshell-server', '-E',
         'test(/^(credentials|grpc::provider_credentials|ssh_identity|supervisor_pool)::tests::/)'])


def binary_plan(cli, gateway):
    binaries = [('openshell-cli', 'openshell', cli),
                ('openshell-gateway', 'openshell-gateway', gateway),
                ('openshell-driver-docker', 'openshell-driver-docker', gateway),
                ('openshell-driver-podman', 'openshell-driver-podman', gateway)]
    if '-unknown-linux-' in gateway:
        binaries.extend([('openshell-supervisor', 'openshell-supervisor', gateway),
                         ('openshell-sandbox', 'openshell-sandbox', cli)])
    return binaries


def build(version, cli, gateway):
    output = Path('dist-native')
    output.mkdir(exist_ok=True)
    # The gateway starts the Docker and Podman compute drivers as separate
    # programs found next to it, so a release ships them with the gateway.
    for package, binary, target in binary_plan(cli, gateway):
        run(['cargo', 'auditable', 'build', '--locked', '--release', '--target', target,
             '--package', package, '--bin', binary])
        path = Path(os.environ.get('CARGO_TARGET_DIR', 'target')) / target / 'release' / binary
        verify_elf(path, target)
        reported = subprocess.check_output([*binary_command(path, target), '--version'], text=True).strip()
        if not reported.startswith(binary + ' ' + version):
            raise ValueError('Built binary version differs from its selected input')
        sbom = subprocess.check_output(['syft', 'file:' + str(path), '-o', 'cyclonedx-json'],
                                       env={**os.environ, 'SYFT_CHECK_FOR_APP_UPDATE': 'false'})
        if not any(row.get('purl', '').startswith('pkg:cargo/') for row in json.loads(sbom).get('components', [])):
            raise ValueError('Auditable Rust dependency metadata is missing')
        (output / (binary + '.cdx.json')).write_bytes(sbom)
        with (output / (binary + '-' + target + '.tar.gz')).open('wb') as raw:
            with gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode='w') as archive:
                    for source, name in [(path, 'bin/' + binary), (Path('LICENSE'), 'LICENSE'),
                                         (Path('LICENSE-UPSTREAM'), 'LICENSE-UPSTREAM')]:
                        info = tarfile.TarInfo(name)
                        info.size = source.stat().st_size
                        info.mode = 0o755 if name.startswith('bin/') else 0o644
                        with source.open('rb') as stream:
                            archive.addfile(info, stream)


if __name__ == '__main__':
    version = prepare()
    cli, gateway = target_pair()
    if sys.argv[1:] == ['test']:
        test(gateway)
    elif sys.argv[1:] == ['build']:
        build(version, cli, gateway)
    else:
        raise ValueError('Expected test or build phase')
