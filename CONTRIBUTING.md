# Contributing to OpenShell (Hamster fork)

Thanks for your interest. This repository is Hamster's fork of
[OpenShell](https://github.com/ai-openshell/openshell); [FORK.md](FORK.md) says
what is different here.

## Upstream first

- **A fix or feature that is not specific to Hamster belongs upstream.** Open it
  in [ai-openshell/openshell](https://github.com/ai-openshell/openshell) and follow
  [upstream's contributing guide](https://github.com/ai-openshell/openshell/blob/main/CONTRIBUTING.md).
  We pick it up when we next sync.
- **A change to one of this fork's own additions** (see [FORK.md](FORK.md)) is
  welcome here. Open an issue first for anything larger than a small fix, so we
  can agree on the approach.
- **Bugs:** report a bug in this fork's changes in this repository's issues, and a
  bug that also happens upstream to upstream.

## Making a change

1. Fork the repository and create a branch from `main`.
2. Make the change, with tests. Keep it focused: one problem per pull request.
3. Run the checks for the code you changed (see [Main Tasks](#main-tasks) and
   [TESTING.md](TESTING.md)), at least `mise run pre-commit` or the equivalent
   `cargo fmt`, `cargo clippy` and `cargo test` for the crates you touched.
4. Open a pull request and fill in the template: what changes, why, and how you
   checked it.

## Contributor License Agreement

Before we can merge your first pull request, you sign our
[Contributor License Agreement](CLA.md) (CLA) once. To sign, reply on that
pull request with this exact sentence: "I have read the CLA Document and I
hereby sign the CLA". The CLA then covers all your later contributions to
Hamster's repositories. The agreement is based on the Apache Individual
Contributor License Agreement. You keep the copyright in your work, and you
grant Hamster a licence to use it, including the right to relicense it. To
sign on behalf of a company, contact max@tryhamster.com.

The agreement covers contributions to this fork. A change you send upstream
instead follows upstream's rules, which ask for a
[Developer Certificate of Origin](DCO) sign-off on each commit.

## The Critical Rule

**You must understand your code.** Using AI agents to write code is not just acceptable, it's how this project works. But you must be able to explain what your changes do and how they interact with the rest of the system. If you can't, don't submit it.

Submitting agent-generated code without understanding it — regardless of how clean it looks — wastes maintainer time and will result in your PR being closed. Repeat offenders will be blocked from the project.

## AI Usage

OpenShell is agent-first, not agent-only. The distinction matters:

- **Do** use agents to explore the codebase, run diagnostics, generate code, and iterate on implementations.
- **Do** use the skills in `.agents/skills/` — they exist to make your agent effective.
- **Do** interrogate your agent until you understand every edge case and interaction in your changes.
- **Don't** submit code you can't explain without your agent open.
- **Don't** use agents as a substitute for understanding the system. Read the RFCs, crate READMEs, and published docs.

## Development setup

The development setup is the same as upstream's. The sections below are kept from
upstream's guide.

## Prerequisites

Native Windows development uses the [`windows` branch](https://github.com/ai-openshell/openshell/tree/windows).
Follow [Native Windows support](WINDOWS.md) for checkout, MSVC prerequisites,
runtime requirements, and limitations. Target Windows implementation PRs at
`windows`. Shared documentation can merge into `main`, but Windows-specific
source and task links must continue to point to `windows`.

Install [mise](https://mise.jdx.dev/). This is used to set up the development environment.

```bash
# Install mise (macOS/Linux)
curl https://mise.run | sh
```

After installing `mise`, activate it with `mise activate` or [add it to your shell](https://mise.jdx.dev/getting-started.html).

Shell setup examples:

```bash
# Bash
echo 'eval "$(~/.local/bin/mise activate bash)"' >> ~/.bashrc

# Fish
echo '~/.local/bin/mise activate fish | source' >> ~/.config/fish/config.fish

# Zsh
echo 'eval "$(~/.local/bin/mise activate zsh)"' >> ~/.zshrc
```

Linux/macOS development requirements:

- Rust 1.94+
- Python 3.11+
- Docker (running)

### Nix setup

The `nix develop` shell and `nix run .#…` apps, such as tmachine and the test
guests, need Nix with flakes. We recommend
[Determinate Nix](https://docs.determinate.systems/), which CI also uses and
which enables flakes by default. With another installer,
[enable flakes](https://wiki.nixos.org/wiki/Flakes#Enabling_flakes_permanently)
yourself.

To download prebuilt dependencies instead of building them from source, add
the OpenShell binary cache to your Nix configuration. With Determinate Nix, add
these lines to
[`/etc/nix/nix.custom.conf`](https://docs.determinate.systems/determinate-nix#configuration)
and restart the Nix daemon:

```text
extra-substituters = https://openshell.cachix.org
extra-trusted-public-keys = openshell.cachix.org-1:OAr5MunsfH5PZvUsfD08OtGx5RtcwdNZGJdU5FqLm5w=
```

With other installers, follow the setup instructions for the
[`openshell` Cachix cache](https://app.cachix.org/cache/openshell).

### Z3 installation

The `openshell-prover` crate and standalone `openshell-prover-cli` binary link
directly against Z3. The `openshell-server` crate depends on the prover, and
the `openshell-gateway` binary crate depends on `openshell-server` in turn.
The `openshell-cli` crate does not depend on Z3. The Nix development shell
supplies Z3. For builds outside that shell on macOS and Linux, install the
system Z3 development package; `z3-sys` discovers it through `pkg-config`.
The linker uses the installed static or shared library. The Nix development
shell provides a static Z3 library.

```bash
# macOS
brew install z3

# Ubuntu / Debian
sudo apt install libz3-dev

# Fedora
sudo dnf install z3-devel
```

To build Z3 from source instead, enable `vendored-z3` (requires CMake and a C++
compiler):

```bash
cargo build -p openshell-prover --features vendored-z3
cargo build -p openshell-prover-cli --features vendored-z3
```

Local gateway image and E2E builds enable `vendored-z3` so their
copied gateway binaries do not need a shared Z3 library in the runtime image.

For x86-64 and ARM64 Windows MSVC builds from the `windows` branch, use one of these Z3 paths:

- Prebuilt Z3 (the default for `windows:*` tasks): `z3-sys` downloads the
  pinned Z3 5.1.0 GitHub release for the target architecture on the first
  build. Cargo reuses the extracted archive from its target directory. Windows
  CI authenticates the GitHub API request with `READ_ONLY_GITHUB_TOKEN` and
  preserves the archive in the architecture-specific Cargo target cache. For
  cold local builds, you may set `READ_ONLY_GITHUB_TOKEN` to avoid anonymous
  GitHub API rate limits.
- System Z3: point `Z3_LIBRARY_PATH_OVERRIDE` at the directory containing the
  target-compatible MSVC Z3 library and `Z3_SYS_Z3_HEADER` at the full path to `z3.h`.
  The `windows:*` tasks use this path automatically when `Z3_LIBRARY_PATH_OVERRIDE`
  is set.

`openshell-prover` itself has no `bindgen`/`libclang` dependency, so building
just this crate does not require `LIBCLANG_PATH`:

```powershell
cargo build -p openshell-prover --target x86_64-pc-windows-msvc --features prebuilt-z3
```

### Windows full build

Run these commands in a `windows`-based checkout. To build the full set of
Windows binaries, including `openshell-gateway.exe`, `openshell.exe`,
`openshell-supervisor.exe`, and `openshell-windows-sandbox.exe`,
use the `windows:build:x64` mise task instead of a
single-crate `cargo build`. It downloads the pinned prebuilt Z3 release by default. A
full build also compiles crates that use `bindgen` (e.g. the MXC driver on
Windows), so it requires `libclang.dll`; if LLVM is not on the default search
path, set `LIBCLANG_PATH` to the directory containing `libclang.dll`:

```powershell
$env:LIBCLANG_PATH='C:\Program Files\Microsoft Visual Studio\2022\<Edition>\VC\Tools\Llvm\x64\bin'
mise run --skip-tools windows:build:x64
```

For ARM64, use `windows:build:arm64` with ARM64 MSVC components and host-native
LLVM. Keep the matching `libz3.dll` staged by the build beside the executables.
See [Windows validation](https://github.com/ai-openshell/openshell/blob/windows/TESTING.md#native-windows-validation)
for native tests and MXC E2E requirements. Docker is not required for the native
Windows build or MXC runtime.

To use a local x64 Z3 release instead of the prebuilt download, set
`Z3_LIBRARY_PATH_OVERRIDE` and `Z3_SYS_Z3_HEADER` before running the task:

```powershell
$env:Z3_LIBRARY_PATH_OVERRIDE='C:\path\to\z3-5.1.0-x64-win\bin'
$env:Z3_SYS_Z3_HEADER='C:\path\to\z3-5.1.0-x64-win\include\z3.h'
mise run --skip-tools windows:build:x64
```

### macOS build tools

Install Apple Command Line Tools before building locally:

```bash
xcode-select --install
```

## Getting Started

The gateway and shell shortcuts below describe Linux/macOS development.
For native Windows, use the [Windows build and runtime instructions](WINDOWS.md).

```bash
# One-time trust
mise trust

# Run a standalone gateway for local development
mise run gateway
```

## Building the `openshell` CLI

Inside this repository, `openshell` is a local shortcut script at `scripts/bin/openshell`. The script will

1. Build `openshell-cli` if needed.
2. Run the local debug CLI binary under `target/debug/openshell`.

Because `mise` adds `scripts/bin` to `PATH` for this project, you can run `openshell` directly from the repo.

```bash
openshell --help
openshell sandbox create -- codex
```

### Rust build cache

Mise preserves an existing `SCCACHE_DIR` so each environment can choose where
to store compiler cache entries. When `SCCACHE_DIR` is unset, OpenShell uses
the worktree-local `.cache/sccache` directory. To make cache entries available
to multiple worktrees on a workstation, set the variable to a user-level
directory before activating mise. For example:

```shell
export SCCACHE_DIR="$HOME/.cache/openshell/sccache"
```

CI can select a different directory or configure a remote sccache backend
without changing the workstation setting. Cargo output remains in each
worktree's `target/` directory.

OpenShell does not set `SCCACHE_BASEDIRS`. Sccache loads base directories when
its machine-local daemon starts, but the correct workspace root differs for
each worktree. Cache reuse therefore depends on the compiler inputs: outputs
that embed absolute paths, including Rust dependencies in some builds, can
still miss across worktrees.

## Container Image Base Overrides

The gateway and supervisor Dockerfiles accept `GATEWAY_BASE_IMAGE` and
`SUPERVISOR_BASE_IMAGE` build arguments. Omitting them keeps the pinned
distroless defaults. To build with your own bases, pass the argument through
the corresponding task:

```shell
mise run build:docker:gateway -- --build-arg GATEWAY_BASE_IMAGE=registry.example.com/gateway-base:tag
mise run build:docker:supervisor -- --build-arg SUPERVISOR_BASE_IMAGE=registry.example.com/supervisor-base:tag
```

Choose bases that provide the GNU runtime libraries required by the binaries
and CA certificates for the target architecture. Validate the resulting images
with your deployment. The sandbox image uses `scratch` and has no base override.

## Main Tasks

These are the primary `mise` tasks for day-to-day development:

| Task                 | Purpose                                                 |
| -------------------- | ------------------------------------------------------- |
| `mise run gateway`   | Run a standalone gateway for local development          |
| `mise run sandbox`   | Create or reconnect to the dev sandbox                  |
| `mise run test`      | Default test suite                                      |
| `mise run e2e`       | Default end-to-end test lane                            |
| `mise run ci`        | Full local CI checks (lint, compile/type checks, tests) |
| `mise run docs`      | Validate Fern docs locally                              |
| `mise run helm:docs` | Regenerate the Helm chart README                        |
| `mise run clean`     | Clean build artifacts                                   |

## Project Structure

| Path            | Purpose                                       |
| --------------- | --------------------------------------------- |
| `crates/`       | Rust crates                                   |
| `crates/openshell-policy-schema/` | Canonical authored policy DTOs and bounded YAML/JSON parser |
| `crates/openshell-prover-cli/` | Standalone local policy boundary checker |
| `python/`       | Python SDK and bindings                       |
| `sdk/go/`       | Go SDK (types, gRPC clients, converters)      |
| `sdk/typescript/` | TypeScript SDK (Connect client and generated protobuf bindings) |
| `proto/`        | Protocol buffer definitions and [public API conventions](proto/README.md) |
| `tasks/`        | `mise` task definitions and build scripts     |
| `tests/testkit/` | Support library for SDK-driven end-to-end suites |
| `tests/suites/` | End-to-end suites, grouped by test family |
| `tests/tmachine/` | QEMU test machines provisioned with Ansible, and the `Session` API that drives them |
| `tests/runner/` | `openshell-test-runner`: runs a test family in a tmachine environment and checks the results |
| `deploy/`       | Dockerfiles, Helm chart, Kubernetes manifests |
| `docs/`         | Published Fern docs source, navigation, and content assets |
| `fern/`         | Fern site config, components, and theme assets |
| `plans/`        | Local plans (git-ignored)                     |
| `rfc/`          | Request for Comments proposals                |
| `skills/`       | Public skills for using and operating OpenShell |
| `.agents/`      | Contributor skills and persona definitions    |

## RFCs

New features always start as GitHub issues using the feature request template. For cross-cutting architectural decisions, API contract changes, or process proposals that need broad consensus, maintainers may ask for an RFC from the issue and assign an RFC number there. RFCs live in `rfc/`. See [rfc/README.md](rfc/README.md) for the full lifecycle and guidelines.

## Public API conventions

Follow [the protobuf API conventions](proto/README.md) when adding or changing
gRPC contracts. The guide defines entity-reference naming, workspace selectors,
field design, and schema-evolution rules.

## Pull requests

### Commit messages

This project uses [Conventional Commits](https://www.conventionalcommits.org/). All commit messages must follow the format:

```text
<type>(<scope>): <description>

[optional body]

[optional footer(s)]
```

**Types:**

- `feat` - New feature
- `fix` - Bug fix
- `docs` - Documentation only
- `chore` - Maintenance tasks (dependencies, build config)
- `refactor` - Code change that neither fixes a bug nor adds a feature
- `test` - Adding or updating tests
- `ci` - CI/CD changes
- `perf` - Performance improvements

**Examples:**

```text
feat(cli): add --verbose flag to openshell run
fix(sandbox): handle timeout errors gracefully
docs: update installation instructions
chore(deps): bump tokio to 1.40
```

## Code of Conduct

Everyone taking part follows our [Code of Conduct](CODE_OF_CONDUCT.md).
