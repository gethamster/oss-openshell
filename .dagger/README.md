# Managed System releases

`release.json` runs the System federation release through the managed Dagger
controller. Set `OPENSHELL_VERSION` to the accepted `0.1.N-system.M` version in
the controller configuration, named after the upstream base (for example
`0.1.11-system.1`); that value is part of the build identity. Each release
ships the CLI, the gateway, and the Docker and Podman compute drivers the
gateway starts from its own directory. Linux releases also retain the static
sandbox and GNU supervisor executables that verify and use its session credentials.

Linux workers use the pinned Nix image and this repository's `flake.lock`, Rust
toolchain, GNU sysroots and musl CLI targets. Linux ARM64 releases cross-compile
on native AMD64 using the `release-arm64` shell and the existing ARM GNU/musl
toolchains. Cargo and Nextest execute their ARM tests through `qemu-aarch64`
against the pinned ARM Ubuntu runtime root, and every packaged ELF must match
its selected architecture and pass its version probe through that runner.
The ARM root receives the execution network's hosts, resolver and NSS files;
an ARM resolver probe verifies IPv4 and IPv6 localhost before the tests run.
Host build scripts and linkers run natively: both Mold and bfd crashed when
the compiler host itself ran under ARM user-mode emulation. The regular release
shell realizes only the host platform’s CLI and gateway sysroots; the full
development shell continues to expose every cross target. The native macOS ARM64 worker needs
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
because commits share a release version. The build also fails unless all six Linux
shipped binaries were written by this run. Targets are named by platform,
toolchain (from `rust-toolchain.toml`) and profile. The Nix image has no `flock`,
so the recipe adds Ubuntu's. `scripts/cache-guard-test.sh` shows the failure and
the guard in a Rust container.

The controller owns source admission, artifact receipts and R2 publication.
Source and publication credentials are not inputs to these build commands.
The existing GitHub release workflow remains enabled until the managed outputs
have completed platform and runtime qualification.

## Retained gateway image

`.dagger/gateway-image.json` packages the retained Linux GNU gateway
and Docker/Podman drivers, plus the matching sandbox and supervisor, for AMD64 or
ARM64. It takes one controller-frozen `binaries` artifact input from a successful
`oss-openshell-linux-amd64` or `oss-openshell-linux-arm64` build of this
repository. The receipt's platform selects which, and it must match the
platform the recipe runs on.
The controller authenticates the receipt hash, build identity and selected
artifact bindings, then verifies every staged file against those bindings.
The recipe accepts no separate manual download or release-pin argument.

The input must contain its controller `receipt.json` and exactly the four GNU archives and the static musl sandbox
archive under `artifacts/`. The recipe derives the binary source, native build,
release version, and archive hashes and sizes from that receipt, validates the
repository, project, platform and version format, and verifies the bytes before
extracting only the expected regular files. To package another retained native
release, update the project's frozen artifact input; no recipe change or native
recompilation is required. All runtime images consume the same frozen binary source and native build.
This recipe never invokes Cargo or Nix.

The existing gateway Dockerfile supplies the pinned Distroless Debian 13 base,
nonroot user, entrypoint and driver paths. Before retaining the OCI archive,
the recipe checks each ELF interpreter and dependencies, resolves the libraries
inside that runtime, and runs each bundled binary with `--version`. The sandbox image remains a
static, nonroot scratch image; the supervisor retains its pinned Distroless bases.
The scratch image retains its Dockerfile rootfs and runtime configuration while binding
the selected CPU platform explicitly. Its required version probe executes the resulting image.
`openshell-gateway.oci.tar`, `openshell-supervisor.oci.tar`,
`openshell-sandbox.oci.tar` and `gateway-image-receipt.json` are the managed outputs. The receipt and image labels distinguish the packaging source commit
from the binary source and native build; packaging a newer wrapper does not
imply that newer Rust changes were compiled into these binaries.

The existing managed publication contract calls `publish-image` with
`REGISTRY_IMAGE` ending in `/openshell-gateway` and `REGISTRY_TOKEN`. It imports
the retained images and returns immutable registry digests for the gateway
and the fixed `openshell-supervisor` and `openshell-sandbox` sibling repositories. Hosted gateway
selection and rollout remain separate from image publication.

Run the input-boundary tests with `python3 .dagger/gateway_image_test.py`.
The managed `runtime` check exercises the actual image, including library
resolution and binary versions, before publication.
