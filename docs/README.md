# Virtual patching demo

[Patch manager implementation](patch-manager.md) · [POC architecture](virtual-patching-poc.md) · [Reconciliation design](virtual-patching-package-management.md)

## Run the standalone C daemon

From the repository root on Linux, build both `gc-detection-agent` and `vp-cli`
directly in `bin/`. The build needs Make, a C compiler, Cargo, and the
development packages for libelf and zlib. Building the CVE packages also
requires Python 3, tar, Clang with the BPF target and libbpf development files.

```sh
make
./bin/gc-detection-agent -v --storage ./bin/storage
```

The default build also runs `make packages`. It discovers examples with a
`CVE-*/manifest.yaml`, builds their artifacts, and places each archive alongside
its extracted directory in `bin/storage/vp/`. It copies the example policy to
`bin/storage/policy.json`. Building does not apply the policy.

To preview it from the repository root with the daemon above, run

```sh
./bin/vp-cli --socket ./bin/storage/vp.grpc.sock --policy ./bin/storage/policy.json
```

From the repository root, use `make gc-detection-agent` or `make vp-cli` to build just one executable.
To link only the daemon with an existing archive and skip Cargo, use
`make gc-detection-agent DARUST_LIB=/absolute/path/to/libdarust.a`.

The daemon runs in the foreground and logs to stderr. Omit `-v` to suppress
debug messages. Without `--storage`, it uses `$WORK/storage`, then
`$GC_ROOT/storage`, then `./storage`. Rust creates the `vp/` package directory and
one `vp.grpc.sock` for diagnostics and control there. The socket uses
mode `0600` and checks the caller’s UID.
Press Ctrl+C or send SIGTERM to stop the worker and remove the socket.

This host starts the Rust worker with an empty policy. The TLS aggregator
and controller workflow below requires the original Guardicore agent.

## Run Tetragon v1.8.0

For Tetragon packages, run `./run-tetragon` from `bin/` before
starting the agent. This starts a privileged Docker container with host PID
and cgroup namespaces and mounts the host root read-only at `/host`.
It exposes gRPC locally through a Unix socket in a private directory.

After the readiness check succeeds, start the agent in a second terminal
from `bin/` using the same user.

```sh
./gc-detection-agent --storage ./storage
```

At startup the VP worker registers native eBPF (when built in), then Tetragon.
It waits for both attempts before opening the VP gRPC socket and processing
assignments. A failed registration leaves the other handler available.
Tetragon defaults to `tetragon/tetragon.sock` under the storage directory
and uses `/host` for container paths. If Tetragon starts later, restart the agent.
An explicit `TETRAGON_SOCKET` takes precedence and defaults to native paths.
Set `TETRAGON_HOST_ROOT=/host` with a custom Docker socket. Press Ctrl+C in the
launcher terminal to stop Tetragon.

## Load policy.json in the terminal UI

From `agents/detection`, save the following as `policy.json`. Each package ID
refers to a package staged under `bin/storage/vp/` at the repository root.

```json
{
  "packages": ["CVE-2026-109619"],
  "modes": {"CVE-2026-109619": "monitor"}
}
```

With the daemon running, open a second terminal in `agents/detection` as the same user.

```sh
../../bin/vp-cli --socket ../../bin/storage/vp.grpc.sock
```

For a custom daemon storage directory, pass `--socket /path/to/storage/vp.grpc.sock`.

On **1 Policy**, press **p** to read the file and preview the full replacement.
Use **j/k** to scroll, **y** to send the preview over gRPC, or **Esc** to cancel.
Press **p** again after canceling to reload changes from disk. The default file
is `policy.json` in the current working directory. The control socket is
`vp.grpc.sock` for all reads and writes.

The `packages` list is required. Use `{"packages":[]}` to withdraw all packages.
The optional `modes` map accepts `default`, `monitor`, `enforce` or their
protobuf names below. After acceptance, check **2 Packages** and **4 Instances**
for the results of asynchronous processing.

### Tetragon package modes

Both Tetragon examples default to `monitor`. Their monitoring policies use only
`Post` actions. Tetragon reports [monitor-only mode](https://tetragon.io/docs/concepts/tracing-policy/mode/)
for policies without enforcement actions. The agent shows `monitoring` in
**4 Instances** and labels matching events `monitor` in **5 Incidents**.
A match can be legitimate activity.

| Package | Monitor | Explicit enforce |
| --- | --- | --- |
| CVE-2024-0582 | Observe buffer ring registration | Deny registration with EPERM |
| CVE-2024-2961 | Observe calls to gconv | Override the call or terminate the caller, depending on Tetragon capabilities |

After changing modes, verify the new instance and the removal of any previous
blocking policy. A failed replacement can leave the earlier policy active.

## Apply a policy over gRPC

From a second terminal in `agents/detection`, use the same user as the daemon.
This example requests a locally staged package under `../../bin/storage/vp/CVE-2026-109619/`.

```sh
grpcurl -plaintext -unix -import-path rust -proto vp.proto \
  -d '{"packages":["CVE-2026-109619"],"modes":{"CVE-2026-109619":"MODE_MONITOR"}}' \
  ../../bin/storage/vp.grpc.sock vp.v1.VpControl/ApplyPolicy
```

An empty response (`{}`) acknowledges the assignment in memory. The patch
manager processes it asynchronously.

### Query the agent

The TUI uses a single gRPC channel. It refreshes the active tab every two
seconds, when switching tabs, or when you press **r**. Other counts show the
last result for that tab. A dash means the tab has not loaded yet.

| Tab | RPC | Result |
| --- | --- | --- |
| Policy | GetPolicy | Desired packages, mode overrides and resolution by ID |
| Packages | ListPackages | Selected variants and package errors |
| Patches | ListPatches | Successfully selected patches |
| Instances | ListInstances | All tracked revisions with selection and status |
| Incidents | ListIncidents | Most recent 100 events, newest first |
| eBPF | ListInstances | Instances filtered on the server by worker |
| Handlers | ListHandlers | Registration status, last check time and any error for each handler |

Press **7** to check handler health. An `init_failed` handler is unavailable
until the next startup. A registered handler marked `unhealthy` can recover on
the next successful inventory or idle health check.

Run these commands from `agents/detection`. Each read returns cached agent
state. Worker-specific `extendedInfo` contains JSON text.

```sh
for rpc in GetPolicy ListPackages ListPatches ListInstances ListIncidents ListHandlers; do
  grpcurl -plaintext -unix -import-path rust -proto vp.proto -d '{}' \
    ../../bin/storage/vp.grpc.sock "vp.v1.VpControl/$rpc"
done
grpcurl -plaintext -unix -import-path rust -proto vp.proto -d '{"worker":"ebpf"}' \
  ../../bin/storage/vp.grpc.sock vp.v1.VpControl/ListInstances
```

### Replace or withdraw assignments

Every accepted call replaces the entire assignment, including any prior CJR
assignment. Omit `modes` for package defaults. Use `MODE_MONITOR` or
`MODE_ENFORCE` for packages with mode-specific variants. Unknown mode values
and modes for unassigned packages return `INVALID_ARGUMENT` and preserve the
previous assignment.

To withdraw all assigned packages, send an empty policy.

```sh
grpcurl -plaintext -unix -import-path rust -proto vp.proto \
  -d '{"packages":[]}' ../../bin/storage/vp.grpc.sock vp.v1.VpControl/ApplyPolicy
```

## Test VP Control

From `agents/detection`, run the CJR and gRPC tests directly. The full Rust
suite also needs the two example packages compiled with Clang's BPF target.

```sh
cargo test --locked --manifest-path rust/Cargo.toml --test command --test grpc

make -C cve-examples/CVE-2022-37434
make -C cve-examples/CVE-2026-109619
cargo test --locked --manifest-path rust/Cargo.toml
```

## Run `gc-detection-agent` with TLS

```
  Terminal 1 — the fake aggregator (type commands here):
  C=~/guardicore-vp/agents/agent-common/tests/certs  openssl s_server -quiet -accept 127.0.0.1:18443 \
    -cert $C/test_server_cert.pem -key $C/test_server_key.pem -CAfile $C/test_ca.pem -Verify 1

  Terminal 2 — the agent, connecting to it:
  A=~/guardicore-vp/agents; C=$A/agent-common/tests/certs; R=/tmp/gc-detection-root
  docker run --rm -it --net=host -v $A:$A -v $R:$R -e GC_ROOT=$R \    gcpregistry.guardi:80/guardicore-14123419/gc-infrastructure-images/abb/linux-generic-amd64:r28.7 \
    $A/cmake-agent-build-linux-generic-amd64-release/gc-detection-agent -m tcp-tls -p 127.0.0.1:18443 \
    -r guardicore-detection-server-v2 -A $C/test_ca.pem -C $C/test_cert.pem -K $C/test_key.pem \
    -v -l $R/logs/detection-tls.log
```
