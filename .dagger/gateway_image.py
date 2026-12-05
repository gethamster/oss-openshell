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

BINARY_SOURCE = '2dd0fe2100e3040eafa347b6dc1500cdd2c5aa53'
NATIVE_BUILD = 'bcec8cca80032095289e78fe03b1bd5e2f74a03d587b91bcbac6ee0588cad3e7'
VERSION = '0.1.11-system.6'
ARCHIVES = {
    'openshell-gateway': ('77486b80791de17f44fe5912bbaec6f93e92cc1ce37d5f8a1acecda17df019b3', 45392347),
    'openshell-driver-docker': ('f86068d1de91b3bed08b5f1d6d088020430f76892fd83942486ef7cf82ad7b43', 7263465),
    'openshell-driver-podman': ('6467f2f6fc4f4cd7abbfc64ef5343c9c0765e968bc28f8c16624bc22c49b2560', 5948471),
}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_receipt(value):
    build, result = value['build'], value['result']
    if (build['id'] != NATIVE_BUILD or build['state'] != 'succeeded'
            or build['source']['commit_sha'] != BINARY_SOURCE
            or build['source']['project_id'] != 'oss-openshell-linux-amd64'
            or build['configuration']['platform'] != 'linux/amd64'
            or build['configuration']['variables'] != {'OPENSHELL_VERSION': VERSION}
            or result['outcome']['status'] != 'succeeded'):
        raise ValueError('The gateway image requires its exact successful native build')
    artifacts = result['outcome']['artifacts']
    for binary, (sha256, size) in ARCHIVES.items():
        name = binary + '-x86_64-unknown-linux-gnu.tar.gz'
        if [row for row in artifacts if row['name'] == name] != [
                {'name': name, 'sha256': sha256, 'size': size}]:
            raise ValueError('Native archive receipt differs: ' + name)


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


def elf_details(binary):
    header = subprocess.check_output(['readelf', '-h', str(binary)], text=True)
    program = subprocess.check_output(['readelf', '-l', str(binary)], text=True)
    dynamic = subprocess.check_output(['readelf', '-d', str(binary)], text=True)
    if 'ELF64' not in header or 'Advanced Micro Devices X86-64' not in header:
        raise ValueError('Native archive is not Linux AMD64 ELF64')
    match = re.search(r'Requesting program interpreter: ([^\]]+)', program)
    if not match or match[1] != '/lib64/ld-linux-x86-64.so.2':
        raise ValueError('Native archive has an unexpected GNU interpreter')
    needed = re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic)
    if not needed or 'libc.so.6' not in needed:
        raise ValueError('Native archive must be a dynamically linked GNU binary')
    return {'interpreter': match[1], 'needed': needed}


def stage(inputs, source, output, identity):
    wrapper = json.loads(identity)['commit_sha']
    if not re.fullmatch('[a-f0-9]{40}', wrapper):
        raise ValueError('Managed wrapper source identity is required')
    if {path.name for path in inputs.iterdir()} != {'binaries'}:
        raise ValueError('Exactly one frozen binaries input is required')
    retained = inputs / 'binaries'
    validate_receipt(json.loads((retained / 'receipt.json').read_text()))
    dockerfile = source / 'deploy/docker/Dockerfile.gateway'
    base = re.search(r'^ARG GATEWAY_BASE_IMAGE=(\S+)$', dockerfile.read_text(), re.M)
    if not base or not re.fullmatch(r'gcr.io/distroless/cc-debian13:nonroot@sha256:[a-f0-9]{64}', base[1]):
        raise ValueError('Gateway base must retain the pinned Distroless Debian 13 image')
    context = output / 'context'
    staged = context / 'deploy/docker/.build/prebuilt-binaries/amd64'
    staged.mkdir(parents=True)
    shutil.copyfile(dockerfile, context / 'deploy/docker/Dockerfile.gateway')
    records = []
    for binary, (sha256, size) in ARCHIVES.items():
        name = binary + '-x86_64-unknown-linux-gnu.tar.gz'
        archive = retained / 'artifacts' / name
        if archive.stat().st_size != size or digest(archive) != sha256:
            raise ValueError('Native archive bytes differ: ' + name)
        unpacked = output / binary
        extract(archive, binary, unpacked)
        executable = unpacked / 'bin' / binary
        details = elf_details(executable)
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
    receipt = {'schema_version': 1, 'wrapper_source': wrapper, 'binary_source': BINARY_SOURCE,
               'native_build_id': NATIVE_BUILD, 'version': VERSION, 'platform': 'linux/amd64',
               'base_image': base[1], 'binaries': records}
    (output / 'gateway-image-inputs.json').write_text(json.dumps(receipt, sort_keys=True) + '\n')


if __name__ == '__main__':
    stage(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
