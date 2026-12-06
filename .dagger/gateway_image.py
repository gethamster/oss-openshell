# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""Validate and stage retained GNU binaries without rebuilding Rust."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile

PLATFORMS = {
    'linux/amd64': ('oss-openshell-linux-amd64', 'x86_64', 'amd64', 'Advanced Micro Devices X86-64', '/lib64/ld-linux-x86-64.so.2'),
    'linux/arm64': ('oss-openshell-linux-arm64', 'aarch64', 'arm64', 'AArch64', '/lib/ld-linux-aarch64.so.1'),
}
NATIVE_REPOSITORY = '100c77cc-3a7d-4d99-bd39-42675672906c'
BINARIES = {'openshell-gateway': 'gnu', 'openshell-driver-docker': 'gnu', 'openshell-driver-podman': 'gnu',
            'openshell-supervisor': 'gnu', 'openshell-sandbox': 'musl'}


def archive_name(binary, platform="linux/amd64"):
    return binary + "-" + PLATFORMS[platform][1] + "-unknown-linux-" + BINARIES[binary] + ".tar.gz"


def digest(path):
    checksum = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            checksum.update(chunk)
    return checksum.hexdigest()


def validate_receipt(value):
    """Validate the receipt authenticated by the controller's frozen artifact input."""
    build, result = value['build'], value['result']
    source, configuration = build['source'], build['configuration']
    platform = configuration['platform']
    if platform not in PLATFORMS:
        raise ValueError('Unsupported retained runtime platform')
    variables = configuration['variables']
    version = variables.get('OPENSHELL_VERSION', '')
    if (not re.fullmatch('[a-f0-9]{64}', build['id']) or build['state'] != 'succeeded'
            or not re.fullmatch('[a-f0-9]{40}', source['commit_sha'])
            or source['project_id'] != PLATFORMS[platform][0]
            or source['repository_id'] != NATIVE_REPOSITORY
            or configuration['repository_id'] != NATIVE_REPOSITORY
            or set(variables) != {'OPENSHELL_VERSION'}
            or not re.fullmatch(r'0\.1\.(?:0|[1-9][0-9]*)-system\.[1-9][0-9]*', version)
            or result['outcome']['status'] != 'succeeded'):
        raise ValueError('The gateway image requires an authenticated successful native build')
    artifacts = result['outcome']['artifacts']
    archives = {}
    for binary in BINARIES:
        name = archive_name(binary, platform)
        rows = [row for row in artifacts if row['name'] == name]
        if len(rows) != 1:
            raise ValueError('Native archive receipt must contain one entry: ' + name)
        row = rows[0]
        if (set(row) != {'name', 'sha256', 'size'}
                or not re.fullmatch('[a-f0-9]{64}', row['sha256'])
                or type(row['size']) is not int or not 0 < row['size'] <= 160 * 1024 * 1024):
            raise ValueError('Invalid native archive binding: ' + name)
        archives[binary] = (row['sha256'], row['size'])
    return {'binary_source': source['commit_sha'], 'native_build_id': build['id'],
            'version': version, 'platform': platform, 'archives': archives}


def extract(archive, binary, destination):
    """Reject paths, links, duplicate names, and unexpected or oversized members."""
    expected = {'bin/' + binary, 'LICENSE', 'LICENSE-UPSTREAM'}
    with tarfile.open(archive, 'r:gz') as source:
        members = source.getmembers()
        if (len(members) != len(expected) or {row.name for row in members} != expected
                or any(not row.isfile() or row.size <= 0 or row.size > 160 * 1024 * 1024
                       for row in members)):
            raise ValueError('Native archive must contain only its binary and regular license files')
        for member in members:
            target = destination / member.name
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.extractfile(member) as incoming, target.open('xb') as outgoing:
                shutil.copyfileobj(incoming, outgoing)
            target.chmod(0o755 if member.name.startswith('bin/') else 0o644)


def elf_details(binary, static=False, platform="linux/amd64"):
    header = subprocess.check_output(['readelf', '-h', str(binary)], text=True)
    program = subprocess.check_output(['readelf', '-l', str(binary)], text=True)
    dynamic = subprocess.check_output(['readelf', '-d', str(binary)], text=True)
    if 'ELF64' not in header or PLATFORMS[platform][3] not in header:
        raise ValueError('Native archive architecture differs from the selected platform')
    if static:
        if 'INTERP' in program or '(NEEDED)' in dynamic:
            raise ValueError('Sandbox executable must be statically linked')
        return {'interpreter': None, 'needed': []}
    match = re.search(r'Requesting program interpreter: ([^\]]+)', program)
    if not match or match[1] != PLATFORMS[platform][4]:
        raise ValueError('Native archive has an unexpected GNU interpreter')
    needed = re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic)
    if not needed or 'libc.so.6' not in needed:
        raise ValueError('Native archive must be a dynamically linked GNU binary')
    return {'interpreter': match[1], 'needed': needed}


def stage(inputs, source, output, identity, expected_platform=None):
    wrapper = json.loads(identity)['commit_sha']
    if not re.fullmatch('[a-f0-9]{40}', wrapper):
        raise ValueError('Managed wrapper source identity is required')
    if {path.name for path in inputs.iterdir()} != {'binaries'}:
        raise ValueError('Exactly one frozen binaries input is required')
    retained = inputs / 'binaries'
    pins = validate_receipt(json.loads((retained / 'receipt.json').read_text()))
    platform = pins['platform']
    if expected_platform is not None and platform != expected_platform:
        raise ValueError('Native archives differ from the wrapper execution platform')
    expected_names = {archive_name(binary, platform) for binary in BINARIES}
    if {path.name for path in (retained / 'artifacts').iterdir()} != expected_names:
        raise ValueError('Frozen binaries input must contain the gateway and verifier runtime archives')
    dockerfile = source / 'deploy/docker/Dockerfile.gateway'
    base = re.search(r'^ARG GATEWAY_BASE_IMAGE=(\S+)$', dockerfile.read_text(), re.M)
    if not base or not re.fullmatch(r'gcr.io/distroless/cc-debian13:nonroot@sha256:[a-f0-9]{64}', base[1]):
        raise ValueError('Gateway base must retain the pinned Distroless Debian 13 image')
    context = output / 'context'
    staged = context / ('deploy/docker/.build/prebuilt-binaries/' + PLATFORMS[platform][2])
    staged.mkdir(parents=True)
    shutil.copyfile(dockerfile, context / 'deploy/docker/Dockerfile.gateway')
    for kind in ('supervisor', 'sandbox'):
        shutil.copyfile(source / ('deploy/docker/Dockerfile.' + kind), context / ('deploy/docker/Dockerfile.' + kind))
    supervisor = (source / 'deploy/docker/Dockerfile.supervisor').read_text()
    bases = re.findall(r'^ARG (?:SUPERVISOR_BASE_IMAGE|SUPERVISOR_RUNTIME_LIBRARIES_IMAGE)=(\S+)$', supervisor, re.M)
    if len(bases) != 2 or any(not re.fullmatch(r'gcr.io/distroless/[a-z0-9-]+@sha256:[a-f0-9]{64}', value) for value in bases):
        raise ValueError('Supervisor bases must retain immutable Distroless images')
    if not re.search(r'^FROM scratch AS sandbox$', (source / 'deploy/docker/Dockerfile.sandbox').read_text(), re.M):
        raise ValueError('Sandbox image must remain scratch-based')
    records = []
    for binary, (sha256, size) in pins['archives'].items():
        name = archive_name(binary, platform)
        archive = retained / 'artifacts' / name
        if archive.is_symlink() or not archive.is_file() or archive.stat().st_size != size or digest(archive) != sha256:
            raise ValueError('Native archive bytes differ: ' + name)
        unpacked = output / binary
        extract(archive, binary, unpacked)
        executable = unpacked / 'bin' / binary
        details = elf_details(executable, static=binary == 'openshell-sandbox', platform=platform)
        shutil.copyfile(executable, staged / binary)
        (staged / binary).chmod(0o755)
        for license_name in ('LICENSE', 'LICENSE-UPSTREAM'):
            license_path = unpacked / license_name
            if license_path.read_bytes() != (source / license_name).read_bytes():
                raise ValueError('Native and wrapper license files differ')
            if not (context / license_name).exists():
                shutil.copyfile(license_path, context / license_name)
        records.append({'name': binary, 'archive': name, 'archive_sha256': sha256,
                        'archive_size': size, 'binary_sha256': digest(executable), **details})
    receipt = {'schema_version': 1, 'wrapper_source': wrapper, 'binary_source': pins['binary_source'],
               'native_build_id': pins['native_build_id'], 'version': pins['version'],
               'native_receipt_sha256': digest(retained / 'receipt.json'), 'platform': platform,
               'base_image': base[1], 'supervisor_base_image': bases[0], 'binaries': records}
    (output / 'gateway-image-inputs.json').write_text(json.dumps(receipt, sort_keys=True) + '\n')


if __name__ == '__main__':
    stage(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5] if len(sys.argv) > 5 else None)
