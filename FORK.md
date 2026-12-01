# About this fork

This repository is Hamster's fork of [OpenShell](https://github.com/ai-openshell/openshell).
It exists to run the delivery sandboxes in Hamster OSS. Most people should use
upstream; this page says what is different here and how we keep in step.

## What this fork adds

| Area | Change | Sent upstream? |
| --- | --- | --- |
| Gateway identity | OIDC federation and token refresh for the gateway | Not yet |
| Gateway identity | SPIFFE workload identities | Not yet |
| Providers | Provider credential refresh | Not yet |
| Kubernetes driver | Usage accounting | Not yet |
| Podman driver | Podman socket discovery | Not yet |
| VM driver | Allocation tracking | Not yet |
| Policy | Re-admission path for L7 policy updates | Not yet |
| Testing | `openshell-conformance` crate | Not yet |
| Testing | Extra end-to-end hardening tests: bypass detection, credential gating, Landlock, core dumps, GraphQL and JSON-RPC L7 proxying, live policy updates | Not yet |
| Build | Dagger build and release (`dagger.json`, `.dagger/`, `release.json`) | Hamster-specific |
| Deployment | GPU Kubernetes manifests | Not yet |

<!-- TODO(Max): confirm this list and the "Sent upstream?" column with the maintainers; it comes from a tree comparison with upstream main on 2026-11-30. -->

## What upstream has that this fork does not yet

The fork is behind upstream on some recent work, including the container-runtime
crate, the `openshell secret` command, and CLI tests for `doctor` and policy lint.
Upstream's GitHub Actions workflows are not in this fork; our builds run through
Dagger.

## Keeping in sync

- We track upstream's `main` and merge it into this fork regularly. The most
  recent upstream tag merged here is `v0.1.7-pre.6`.
- Our releases are named after the upstream version they are based on, with a
  `-system.N` suffix for our own revisions, for example `v0.1.6-system.6`.
- Fixes that are not specific to Hamster go upstream first. When upstream accepts
  one of our changes, we drop our copy at the next sync.

## Names and trademarks

OpenShell is upstream's name for this software, and NVIDIA created it. This fork
keeps the name so the code, commands and documentation still match upstream. It is
not an official OpenShell release, and upstream's documentation site, packages,
discussions, roadmap and security contacts are upstream's, not ours.
