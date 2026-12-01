# About this fork

This repository is Hamster's fork of [OpenShell](https://github.com/ai-openshell/openshell).
It exists to run the delivery sandboxes in Hamster OSS. Most people should use
upstream; this page says what is different here and how we keep in step.

## What this fork adds

Each row is a change we carry on top of upstream `main`. "Upstream?" says
whether upstream has an equivalent.

| Area | Change | Upstream? |
| --- | --- | --- |
| Gateway identity | OIDC issuer federation: a trusted registry of federated issuers and admitted subjects (`federation_registry_url`), shared federation state, verification from cached keys when the issuer does not answer, and failed key refreshes reported as `UNAVAILABLE` | No |
| Gateway identity | Reach the configured issuer on its own loopback listener (`issuer_transport_origin`, `--oidc-issuer-transport-origin`), and identify OIDC HTTP requests with a user agent | No |
| Compute drivers | `ComputeDriverOperationSettlement` (`proto/compute_driver_operation_settlement.proto`, capability `openshell.compute.operation-settlement`): settle driver operations orphaned by a gateway restart. The microVM (Kata) driver implements it | No |
| Compute drivers | A gateway restart keeps running Docker and Podman sandboxes and their processes. Graceful gateway shutdown no longer stops them (`stop_sandboxes_on_shutdown`, default `false`; `true` restores upstream's stop-and-restart). The Docker driver keeps the supervisor of a running workload when it starts, and on the gateway's startup StartSandbox watches it instead of creating a new one; the Podman driver keeps both containers instead of restarting the workload. The kept supervisor reconnects to the new gateway: the workload accepts only the supervisor process it pinned (RFC 0012). A kept Docker supervisor keeps its additional CA bundle until the sandbox next stops and starts. VM sandboxes still stop with the gateway. The Kata driver's supervisor reconnects too (oss-openshell-kata) | No (deliberate divergence: upstream #2743 stops local sandboxes with the gateway; to be offered upstream as an opt-in setting) |
| Compute | Retry retained sandbox deletions: an explicit delete retries a `Deleting` record left by failed cleanup | No |
| Gateway | `ForwardTcp` relays end when the client goes away | No |
| Persistence | SQLite writes wait on one in-process writer queue, so busy periods do not fail with `database is locked`; `database_busy_timeout_seconds` / `--db-busy-timeout-seconds`; a busy database answers `UNAVAILABLE` / `DATABASE_BUSY` | No (upstream has WAL and a separate relaxed pool, not a writer queue) |
| Credentials | Gateway-internal secrets (sandbox SSH host keys, supervisor launch material) stay in the encrypted database store even when a provider credential driver such as Vault or Kubernetes Secrets is configured; the Helm chart keeps the key-encryption key mounted in that case | No |
| Credentials | Atomically publish the gateway encryption key file | No |
| Providers | Cursor credential renewal in the gateway: refresh strategy `cursor_api_key_exchange` (enum value 7, see [wire numbering](#wire-numbering)) | No |
| Providers | Renew expiring provider credentials for running workloads, with a bounded retry cadence and credential identity required for expired generations | No |
| Providers | Back off repeated unexplained refresh failures, doubling up to the one-hour configuration retry | No |
| Providers | A sandbox still starts when one provider's stored credential is gone: that provider's stored credentials are left out with readiness `CredentialExpired` and a warning, and every other provider still resolves. Any other resolution failure still fails closed. Upstream fails the whole provider environment | No (deliberate divergence) |
| Mutation replay | A provider handler that proves it made no change (provider already exists on create, missing on update) records the refusal; a retry with the same request ID replays `ALREADY_EXISTS` or `NOT_FOUND` | No |
| Kubernetes driver | Reserve and meter hosted sandbox allocations (`billing.rs`), with durable receipts reconciled across restarts | No (Hamster-specific) |
| Images | The supervisor image carries `libgcc_s` for Rust's GNU unwinder | No |
| Build | Dagger and Nix build and release (`dagger.json`, `.dagger/`, `release.json`, `nix/`); upstream's GitHub Actions workflows and contribution automation are removed | Hamster-specific |
| Project | Hamster README, contributor files, licence notes (`LICENSE`, `LICENSE-UPSTREAM`) and this page | Hamster-specific |

### Wire numbering

Upstream gave `ProviderCredentialRefreshStrategy` value 7 to
`GITHUB_APP_INSTALLATION` after we had shipped value 7 as
`CURSOR_API_KEY_EXCHANGE`. Gateways and clients of this fork already store and
send 7 for Cursor, so the fork keeps Cursor at 7 and numbers GitHub App
installations 8. An upstream client that sends 7 for a GitHub App installation
reaches this gateway as a Cursor exchange.

## Sync log

### 2026-12-01: upstream `main` at `54796044f` (after `v0.1.11-pre.3`)

Before this sync the fork sat on upstream `v0.1.7-pre.4` (31 October 2026),
302 commits and four stable releases (`v0.1.7` to `v0.1.10`) behind. The merge
commit records the full resolution. Decisions:

| Our change | Decision | Why |
| --- | --- | --- |
| Go SDK: share the OIDC token bundle schema with the CLI | Dropped | Upstream made the same fix (#4830), then moved the Go SDK to its own repository (#5461). The TypeScript stub package went the same way (#5974). |
| Keep L7 tunnels open across policy reloads, close stale upgraded streams, shared re-admission checks | Dropped | Upstream #5361 keeps raw, passthrough and inspected connections open across reloads that do not affect them, and closes the ones a reload does affect. |
| Count only unresolved mutation admissions toward the caller limit | Dropped | Upstream #5506 makes the per-caller admission limit and replay window configurable (`mutation_admission_limit_per_caller`, `mutation_replay_window_seconds`) and sweeps expired admissions. Recorded provider refusals now hold a slot until the window ends, like successes. Raise the limit or shorten the window in gateway config if duplicate provider creates exhaust it. |
| Retain ownership of refused PostgreSQL test ports | Dropped | Upstream fixed the same flaky fixture with a silent listener. |
| Gateway-internal secrets in the encrypted database store | Kept, rewritten | Upstream moved credential storage into `openshell-credential-issuer` with typed secret owners. The fork now routes sandbox and supervisor-instance owners to the database store inside the issuer, instead of a separate gateway API. |
| Cursor credential renewal, refresh backoff | Kept, moved | Upstream moved refresh minting into `openshell-credential-issuer`. Cursor is a built-in token minter there, and the backoff lives in the refresh engine. |
| SQLite writer queue and busy timeout | Kept | Wired into upstream's retrying database connect at startup. |
| Release contents | Changed | Upstream now runs the Docker and Podman compute drivers as separate programs (`openshell-driver-docker`, `openshell-driver-podman`) that the gateway finds next to itself. A gateway without them stops at startup on Docker installs (local stacks, Mac) and Podman installs (Standalone's standard gateway), so the release ships both with the CLI and gateway. Kubernetes stays inside the gateway, and the Kata driver is reached over its own socket. |
| Everything else in the table above | Kept | No upstream equivalent. |

## Keeping in sync

- We track upstream's `main` and merge it into this fork (merge, not rebase: our
  `main` is public). The most recent upstream commit merged here is in the sync
  log above.
- Our releases are named after the upstream version they are based on, with a
  `-system.N` suffix for our own revisions, for example `v0.1.6-system.6`. The
  release recipe takes the base from the version and uses it as the default
  supervisor image tag unless `OPENSHELL_SUPERVISOR_IMAGE_TAG` names one.
- Fixes that are not specific to Hamster go upstream first. When upstream accepts
  one of our changes, or solves the same problem, we drop our copy at the next
  sync and record it in the sync log.
- Upstream telemetry defaults are kept as upstream ships them; Hamster OSS sets
  its own telemetry settings in configuration.

## Names and trademarks

OpenShell is upstream's name for this software, and NVIDIA created it. This fork
keeps the name so the code, commands and documentation still match upstream. It is
not an official OpenShell release, and upstream's documentation site, packages,
discussions, roadmap and security contacts are upstream's, not ours.
