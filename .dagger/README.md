# Managed System releases

`release.json` runs the System federation release through the managed Dagger
controller. Set `OPENSHELL_VERSION` to the accepted `0.1.N-system.M` version in
the controller configuration, named after the upstream base (for example
`0.1.11-system.1`); that value is part of the build identity. Each release
ships the CLI, the gateway, and the Docker and Podman compute drivers the
gateway starts from its own directory.

Linux workers use the pinned Nix image and this repository's `flake.lock`, Rust
toolchain, GNU sysroots and musl CLI targets. The release shell realizes only
the current host platform’s CLI and gateway sysroots; the full development shell
continues to expose every cross target. The native macOS ARM64 worker needs
Nix installed and uses `.dagger/native.json` with the same release shell. Each
build keeps a Nix profile in its working directory so garbage collection retains
the toolchain until that directory is retired. The
recipe preserves the issuer-federation and credential-isolation checks, builds
each auditable binary once, verifies its embedded Cargo metadata with Syft, and
retains its SBOM and deterministic archive. Both license files are included.

The cargo home and target volumes persist between builds of one project and
branch: `dagger.json` declares `"releases": {"caches": "freshness-guarded"}`, and
Releases then keys this module's cache volumes by the recipe and that scope
instead of by each commit. Each release phase runs under `scripts/cache-guard.sh`.
It holds a lock on the cargo home, empties a volume over its bound (cargo home
12 GiB, each target 60 GiB) and stamps the source newer than every cached output
before cargo runs. Git checkouts carry a 1970 mtime and cargo judges workspace
crates by mtime, so without that stamp a changed crate would look fresh and the
previous commit's binaries would ship; the version check alone cannot catch that,
because commits share a release version. The build also fails unless all four
shipped binaries were written by this run. Targets are named by platform,
toolchain (from `rust-toolchain.toml`) and profile. The Nix image has no `flock`,
so the recipe adds Ubuntu's. `scripts/cache-guard-test.sh` shows the failure and
the guard in a Rust container.

The controller owns source admission, artifact receipts and R2 publication.
Source and publication credentials are not inputs to these build commands.
The existing GitHub release workflow remains enabled until the managed outputs
have completed platform and runtime qualification.
