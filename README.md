# OpenShell (Hamster fork)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue)](LICENSE)
[![Upstream: ai-openshell/openshell](https://img.shields.io/badge/upstream-ai--openshell%2Fopenshell-lightgrey)](https://github.com/ai-openshell/openshell)
[![Security Policy](https://img.shields.io/badge/Security-Report%20a%20Vulnerability-red)](SECURITY.md)

> [!NOTE]
> **This is Hamster's fork of [OpenShell](https://github.com/ai-openshell/openshell)**,
> the sandbox runtime for AI agents created by NVIDIA (upstream has moved from
> `NVIDIA/OpenShell` to `ai-openshell/openshell`). It runs the delivery sandboxes in
> [Hamster OSS][hamster-oss]. **Most people should use upstream.** Use this fork only
> if you need one of the [changes listed below](#what-this-fork-changes).

OpenShell is the safe, private runtime for fleets of autonomous AI agents. Agents
are most useful when they can read files, install packages, call APIs, and use
credentials. OpenShell gives them that capability without giving them
unrestricted access to your data, secrets, or network. You declare what each
agent can touch in a policy, and OpenShell enforces it. *(Upstream's description.)*

## What this fork changes

The fork adds, on top of upstream:

- **Gateway identity:** OIDC federation and token refresh for the gateway, and
  SPIFFE workload identities.
- **Credentials:** provider credential refresh.
- **Drivers:** usage accounting in the Kubernetes driver, Podman socket discovery,
  and allocation tracking in the VM driver.
- **Policy:** a re-admission path for L7 policy updates.
- **Testing:** a conformance test crate and extra end-to-end hardening tests
  (bypass detection, credential gating, Landlock, core dumps, GraphQL and JSON-RPC
  proxying, live policy updates).
- **Build:** a Dagger build and release pipeline.

Some recent upstream work is not merged yet. [FORK.md](FORK.md) has the details,
how we keep in sync with upstream, and which changes we intend to send upstream.

## Quickstart

**For the standard OpenShell**, follow
[upstream's quickstart](https://github.com/ai-openshell/openshell#quickstart).

**For this fork**, download the command-line tool from our
[releases][releases]. Each release has the CLI for macOS on Apple Silicon and
Linux (x86_64 and arm64), the gateway, and a `SHA256SUMS` file:

```sh
VERSION=v0.1.6-system.6
TARGET=aarch64-apple-darwin   # or x86_64-unknown-linux-musl, aarch64-unknown-linux-musl
BASE=https://github.com/gethamster/oss-openshell/releases/download
curl -fLO "$BASE/$VERSION/openshell-$TARGET.tar.gz"
tar -xzf "openshell-$TARGET.tar.gz"
./openshell --version
```

Or build it from source with Rust (stable):

```sh
cargo build --locked --release -p openshell-cli
./target/release/openshell --help
```

From there, the CLI works as upstream's does: `openshell gateway`, `openshell
sandbox create`, `openshell policy` and so on. Upstream's
[documentation](https://github.com/ai-openshell/openshell#explore-further) applies,
and this repository's copy is in [`docs/`](docs).

## How it works

```mermaid
flowchart TD
    client["CLI, SDK or<br/>Hamster OSS sandbox access"] --> gateway["Gateway<br/>control plane: sandboxes, policy, providers"]
    gateway --> driver["Compute driver<br/>Docker, Podman, Kubernetes, VM"]
    driver --> sandbox
    subgraph sandbox["Sandbox"]
      supervisor["Supervisor<br/>filesystem, process and network policy"] --> agent["Agent process"]
    end
    supervisor -- "every connection" --> proxy["Policy proxy<br/>adds credentials only for approved endpoints"]
```

- The **gateway** is the control plane. It creates sandboxes through a compute
  driver and holds policies and provider credentials.
- In each sandbox, the **supervisor** confines which files the agent can reach and
  which system calls it can make. Every network connection passes a policy check,
  and real credentials are added only to requests bound for approved endpoints.
- Policy changes are checked before they apply, so risky new access waits for a
  person to review it.

In Hamster OSS, Studio's *sandbox access* service is the only client that talks to
the gateway, and it asks Studio to authorize every operation. Hamster's
[microVM driver][microvm] is an optional compute driver that runs each sandbox as
its own microVM.

## How it fits with Hamster OSS

| Repository | What it is |
| --- | --- |
| [Hamster OSS][hamster-oss] | Studio, Chief, threads and the installer |
| [Adam][adam] | The Rust agent framework Chief and delivery sandboxes are built on |
| [OpenShell (Hamster fork)][repo] (this one) | Policy-enforced sandboxes for agents |
| [OpenShell microVM driver][microvm] | Runs a sandbox as its own microVM, so agents can use Docker inside it |

## Contributing

Fixes and features that are not specific to Hamster belong
[upstream](https://github.com/ai-openshell/openshell): please send them there
first, and we will pick them up when we sync. Changes to this fork's own
additions are welcome here. [CONTRIBUTING.md](CONTRIBUTING.md) explains the
development setup and checks. Everyone taking part follows our
[Code of Conduct](CODE_OF_CONDUCT.md).

## Community and support

- **Bugs in this fork's changes:** [GitHub Issues][issues] in this repository.
- **Bugs and questions about OpenShell itself:** upstream's
  [issues](https://github.com/ai-openshell/openshell/issues) and
  [discussions](https://github.com/ai-openshell/openshell/discussions).
- **Security problems:** report them privately, as [SECURITY.md](SECURITY.md)
  explains. Do not open a public issue.

## Telemetry

This fork keeps upstream's anonymous telemetry, limited to operational categories
and counts. It is **on by default**, and builds from this repository send it to
upstream's collector at NVIDIA. It does not collect sandbox names, hostnames, file
paths, prompts, credentials, provider or model names, or user content. To turn it
off, set `OPENSHELL_TELEMETRY_ENABLED=false` on the gateway, or
`server.telemetryEnabled=false` for Helm installs. To leave it out of the binary
entirely, build `openshell-core` without its default `telemetry` feature.
<!-- TODO(Max): decide whether this fork's builds and Hamster OSS should turn upstream telemetry off by default. -->

## Notice and Disclaimer

This software automatically retrieves, accesses or interacts with external materials. Those retrieved materials are not distributed with this software and are governed solely by separate terms, conditions and licenses. You are solely responsible for finding, reviewing and complying with all applicable terms, conditions, and licenses, and for verifying the security, integrity and suitability of any retrieved materials for your specific use case. This software is provided "AS IS", without warranty of any kind. The author makes no representations or warranties regarding any retrieved materials, and assumes no liability for any losses, damages, liabilities or legal consequences from your use or inability to use this software or any retrieved materials. Use this software and the retrieved materials at your own risk.

## License

OpenShell, including Hamster-authored additions and modifications, is open source
under the [Apache License 2.0](LICENSE). The original NVIDIA license and copyright
notice are preserved in [LICENSE-UPSTREAM](LICENSE-UPSTREAM), and [NOTICE](NOTICE)
describes this fork's changes. Other third-party materials retain their
respective licenses and notices; see [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

<!-- Repository addresses. When a repository is renamed, change it here. -->
[repo]: https://github.com/gethamster/oss-openshell
[releases]: https://github.com/gethamster/oss-openshell/releases
[issues]: https://github.com/gethamster/oss-openshell/issues
[hamster-oss]: https://github.com/gethamster/oss-system
[adam]: https://github.com/gethamster/adam
[microvm]: https://github.com/gethamster/oss-openshell-kata
