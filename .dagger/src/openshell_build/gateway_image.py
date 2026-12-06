# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0
"""Assemble and publish the retained gateway; never invoke a Rust build."""
import json
import re
import dagger
from dagger import dag

TOOLS = 'ubuntu@sha256:076e7bf82319619f28dd0aa9c02ab34b055ad37100395b4f49a2ffba04fb5e11'
ARCHIVE = 'openshell-gateway.oci.tar'
RECEIPT = 'gateway-image-receipt.json'
PREFIX = 'dev.tryhamster.openshell.'


def immutable_reference(destination, tag, reference):
    pattern = re.escape(destination) + '(?::' + re.escape(tag) + ')?@sha256:[a-f0-9]{64}'
    if not re.fullmatch(pattern, reference):
        raise ValueError('Registry did not return the expected immutable gateway image digest')
    return destination + '@' + reference.rsplit('@', 1)[1]


async def version_output(image, platform, kind, binary):
    if platform != 'linux/arm64' or kind != 'sandbox':
        return await image.with_exec([binary, '--version']).stdout()
    # Foreign scratch images cannot rely on the engine injecting an emulator.
    # Execute the exact scratch filesystem as its original UID through a native,
    # static emulator. This probe is separate from the image we retain/publish.
    emulator = (dag.container(platform=dagger.Platform('linux/amd64')).from_(TOOLS)
                .with_exec(['sh', '-ec', 'apt-get update && apt-get install -y --no-install-recommends qemu-user-static && rm -rf /var/lib/apt/lists/*']))
    runner = '/.openshell-version-qemu'
    probe = (dag.container(platform=dagger.Platform('linux/amd64'))
             .with_rootfs(image.rootfs())
             .with_file(runner, emulator.file('/usr/bin/qemu-aarch64-static'), permissions=0o555, owner='0:0')
             .with_user(await image.user()))
    return await probe.with_exec([runner, binary, '--version']).stdout()


async def build(source, platform, source_identity, artifact_inputs):
    if platform not in {'linux/amd64', 'linux/arm64'}:
        raise ValueError('The retained gateway image requires a supported Linux platform')
    tools = (dag.container(platform=dagger.Platform(platform)).from_(TOOLS)
             .with_exec(['sh', '-ec', 'apt-get update && apt-get install -y --no-install-recommends python3 binutils && rm -rf /var/lib/apt/lists/*']))
    prepared = (tools.with_directory('/inputs', artifact_inputs)
                .with_directory('/source', source, exclude=['.git', 'target', 'dist-native'])
                .with_exec(['python3', '/source/.dagger/gateway_image.py', '/inputs', '/source',
                            '/output', source_identity, platform]))
    receipt = json.loads(await prepared.file('/output/gateway-image-inputs.json').contents())
    output = dag.directory()
    images = []
    specs = [
        ('gateway', '1000:1000', ['/usr/local/bin/openshell-gateway'], ['--bind-address', '0.0.0.0', '--port', '8080'],
         ['openshell-gateway', 'openshell-driver-docker', 'openshell-driver-podman'], receipt['base_image']),
        ('supervisor', '65534:65534', ['/openshell-supervisor'], [], ['openshell-supervisor'], receipt['supervisor_base_image']),
        ('sandbox', '65532:65532', ['/openshell-sandbox'], [], ['openshell-sandbox'], None),
    ]
    for kind, user, entrypoint, args, binaries, base in specs:
        image = prepared.directory('/output/context').docker_build(
            dockerfile='deploy/docker/Dockerfile.' + kind, platform=dagger.Platform(platform),
            build_args=[dagger.BuildArg(name='TARGETARCH', value=platform.split('/')[1])])
        image = (image.with_label('org.opencontainers.image.revision', receipt['wrapper_source'])
                 .with_label('org.opencontainers.image.version', receipt['version'])
                 .with_label(PREFIX + 'wrapper-source', receipt['wrapper_source'])
                 .with_label(PREFIX + 'binary-source', receipt['binary_source'])
                 .with_label(PREFIX + 'native-build', receipt['native_build_id'])
                 .with_label(PREFIX + 'native-receipt-sha256', receipt['native_receipt_sha256']))
        if base:
            image = (image.with_label('org.opencontainers.image.base.name', base.split('@')[0])
                     .with_label('org.opencontainers.image.base.digest', base.split('@')[1]))
        if (str(await image.platform()) != platform or await image.user() != user
                or await image.entrypoint() != entrypoint or await image.default_args() != args):
            raise ValueError('Runtime image changed its platform, nonroot identity or entrypoint: ' + kind)
        for row in receipt['binaries']:
            if row['name'] not in binaries:
                continue
            image = image.with_label(PREFIX + row['name'] + '.archive-sha256', row['archive_sha256'])
            directory = ('/usr/local/bin/' if row['name'] == 'openshell-gateway' else '/usr/libexec/openshell/') if kind == 'gateway' else '/'
            binary = directory + row['name']
            if row['interpreter']:
                row['resolved_libraries'] = await image.with_exec([row['interpreter'], '--list', binary]).stdout()
            reported = (await version_output(image, platform, kind, binary)).strip()
            if reported != row['name'] + ' ' + receipt['version']:
                raise ValueError('Retained binary version differs inside runtime image')
            row['reported_version'] = reported
        archive = image.as_tarball()
        name = 'openshell-' + kind + '.oci.tar'
        size = await archive.size()
        checksum = (await tools.with_file('/image.tar', archive).with_exec(['sha256sum', '/image.tar']).stdout()).split()[0]
        images.append({'component': 'openshell-' + kind, 'archive': name, 'archive_size': size, 'archive_sha256': checksum})
        output = output.with_file(name, archive)
    receipt.update({key: value for key, value in images[0].items() if key != 'component'}, images=images)
    return output.with_new_file(RECEIPT, json.dumps(receipt, sort_keys=True) + '\n')


async def publish(platform, artifacts, execution, registry_token, secret_versions, variables):
    values, identity, versions = json.loads(variables), json.loads(execution), json.loads(secret_versions)
    destination = values.get('REGISTRY_IMAGE', '')
    commit, build_id = identity['source']['commit_sha'], identity.get('build_id', '')
    if (platform not in {'linux/amd64', 'linux/arm64'} or set(values) != {'REGISTRY_IMAGE'} or set(versions) != {'REGISTRY_TOKEN'}
            or not re.fullmatch(r'[a-z0-9-]+-docker\.pkg\.dev/[a-z][a-z0-9-]+/[a-z0-9._-]+/openshell-gateway', destination)
            or not re.fullmatch('[a-f0-9]{40}', commit) or not re.fullmatch('[a-f0-9]{64}', build_id)
            or not any(row['name'] == ARCHIVE for row in identity['artifacts'])):
        raise ValueError('Invalid retained gateway image publication binding')
    receipt = json.loads(await artifacts.file(RECEIPT).contents())
    if receipt['wrapper_source'] != commit or receipt['platform'] != platform:
        raise ValueError('Retained runtime wrapper source differs')
    entries = receipt.get('images', [])
    if {item['component'] for item in entries} != {'openshell-gateway', 'openshell-supervisor', 'openshell-sandbox'} or len(entries) != 3:
        raise ValueError('All three runtime images are required')
    references = {}
    for item in entries:
        rows = [row for row in identity['artifacts'] if row['name'] == item['archive']]
        if (item['archive'] != item['component'] + '.oci.tar' or len(rows) != 1
                or rows[0]['sha256'] != item['archive_sha256'] or rows[0]['size'] != item['archive_size']):
            raise ValueError('Retained OCI archive differs from runtime image receipt')
        image = dag.container(platform=dagger.Platform(platform)).import_(artifacts.file(item['archive']))
        labels = {await label.name(): await label.value() for label in await image.labels()}
        if (labels.get('org.opencontainers.image.revision') != commit
                or labels.get(PREFIX + 'wrapper-source') != commit
                or labels.get(PREFIX + 'binary-source') != receipt['binary_source']
                or labels.get(PREFIX + 'native-build') != receipt['native_build_id']
                or labels.get(PREFIX + 'native-receipt-sha256') != receipt['native_receipt_sha256']):
            raise ValueError('Retained image labels differ from wrapper and binary provenance')
        target = destination.rsplit('/', 1)[0] + '/' + item['component']
        tag = commit + '-' + platform.split('/')[1] + '-' + build_id
        reference = await image.with_registry_auth(target.split('/', 1)[0], 'oauth2accesstoken', registry_token).publish(target + ':' + tag)
        references[item['component']] = immutable_reference(target, tag, reference)
    return json.dumps({'image': references['openshell-gateway'], 'images': references,
                       'wrapper_source': commit, 'binary_source': receipt['binary_source'],
                       'native_build_id': receipt['native_build_id']}, sort_keys=True)
