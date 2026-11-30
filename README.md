# Guardicore Virtual Patching Engine (GVP)

**PoC v0.1 — Step 1: Project skeleton**

A standalone Go project for evaluating a common management layer for declarative (Tetragon) and programmable (native eBPF) mitigation backends. This step establishes the repository layout and build/test workflow only. No live daemon, socket, mitigation parser, eBPF loader, enforcement, or Tetragon integration is implemented yet.

## Architecture target

```text
  gvpctl
     |
    gvpd
     |
 Mitigation Manager
     |
 Backend interface
     +----------------+
     |                |
 Tetragon adapter   Native adapter
```

## Prerequisites

- Go 1.23 or newer
- GNU Make and a POSIX shell
- Linux is the intended PoC environment; Step 1 requires no elevated privileges, kernel features, external Go modules, or installed Tetragon.

## Build and verify

```sh
make check
./bin/gvpd --version
./bin/gvpctl --version
./bin/gvpd --help
./bin/gvpctl --help
```

Expected version output:

```text
gvpd 0.1.0-dev
gvpctl 0.1.0-dev
```

Running `gvpd` without arguments prints a scaffold notice and exits. Running `gvpctl` without arguments prints help. Unknown commands fail rather than simulating a successful operation.

## Layout

| Path | Role |
| --- | --- |
| `cmd/gvpd` | Daemon entry point |
| `cmd/gvpctl` | Management CLI entry point |
| `internal/buildinfo` | Shared build metadata |
| `internal/manager` | Future lifecycle orchestration |
| `internal/manifest` | Future package metadata |
| `internal/registry` | Future mitigation inventory |
| `internal/events` | Future normalized telemetry |
| `internal/capabilities` | Future compatibility discovery |
| `internal/backend` | Future backend contract |
| `internal/backend/tetragon` | Future declarative adapter |
| `internal/backend/native` | Future programmable adapter |
| `api` | Future local API |
| `mitigations` | Future demonstration packages |
| `tests` | Future fixtures and integration tests |
| `scripts/smoke-test.sh` | Executable smoke checks |

Reserved Go packages contain documentation only. Dependencies will be introduced in the steps that use them.

## Development workflow

`make build` builds both binaries in `bin/`. `make test` runs Go tests; `make vet` runs static checks; `make fmt` formats source; `make smoke` tests the binaries; `make check` runs all checks. `make clean` removes the generated binaries.

The module path is provisionally `gc-virtual-patching`; change it and its imports to the internal repository path when one is assigned.

## Step 1 acceptance criteria

- Both binaries compile and report their versions.
- Help is available; unsupported arguments fail.
- Repository layout has reserved packages for both backends.
- Formatting, vet, unit tests and CLI smoke tests pass.
- No privileged operations or live mitigation behavior are present.

## Next step

Step 2: define the common mitigation manifest and basic package validation. The backend contract follows in Step 3.
