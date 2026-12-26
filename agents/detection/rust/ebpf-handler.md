# Native eBPF patch handler

The native worker takes a `PatchSpec` containing a compiled BPF ELF and
typed attachment configuration. It validates a plan, resolves targets in
the running system, then loads and attaches the programs. The worker
retains the live objects so it can inspect, extend and remove its deployments.

Non-ASAN `linux-generic-amd64` agent builds and direct Cargo builds enable the
native worker by default. To disable it, set
`-DGC_AGENT_BUILD_DETECTION_NATIVE_EBPF=OFF` in CMake or pass
`--no-default-features` to Cargo.

## 1. Architecture and design summary

### Component view

The [patch manager](src/patch.rs) supplies the selected `PatchSpec` and
consumes the observation. The connections below show how the handler builds
a plan and uses it during reconciliation.

```mermaid
flowchart TB
    Handler["EbpfHandler"]
    Handler -->|apply| Planner["Deployment planner<br/>Plan::build"]
    Handler -->|inventory| Reconcile["Runtime reconciler"]
    Handler -.->|pin or clean up| Pins["Optional pin journal"]
    Planner -->|inspect BPF ELF| Loader["ELF loader"]
    Planner -->|hooks and program names| Reconcile
    Reconcile -->|hook spec| Target["Target resolver<br/>Hook::resolve"]
    Target -->|target ELF and fields| Types["Type and symbol resolver<br/>types::resolve"]
    Types -.->|symbol and field offsets| Target
    Target -.->|resolved target| Reconcile
    Reconcile -->|layout and targets| Deploy["Deployment"]
    Deploy -->|load BPF ELF| Loader
    Deploy -->|attach entry| Adapter["Hook adapter<br/>Resolved::attach"]
```

| Component | Responsibility |
| --- | --- |
| **Handler** | Implements `PatchHandler`. Accepts revisions, owns the registry, runs native operations under its lock on a blocking thread, and removes owned runtimes. [EbpfHandler](src/ebpf/mod.rs) |
| **ELF loader** | Opens the staged **BPF ELF** for metadata inspection. For each new deployment, reopens it, applies program autoload and TCX attach type, then asks libbpf to load it. Libbpf handles kernel BTF and CO-RE relocations. [Open and load](src/ebpf/deployment.rs) |
| **Deployment planner** | Checks architecture, mode declaration, program types, map types and slot bounds. Takes entry hooks from `attach` or infers an eligible single entry from the ELF section. Retains the hooks and the names of entry and tail-call programs to load. [Plan](src/ebpf/deployment.rs) |
| **Target resolver** | Converts a hook specification into attachment inputs. It opens the uprobe or cgroup target, captures device and inode for opened files, and resolves interface names to indices for TCX and XDP. Uprobes pass their opened ELF to the type resolver. [Hook::resolve](src/ebpf/hooks.rs) |
| **Type and symbol resolver** | Reads the **target application or library ELF**. It validates the ABI, turns the named function into an ELF file offset, and reads requested direct member offsets from embedded DWARF. Returns the file offset for attachment and the ordered field offsets for the deployment layout. [types::resolve](src/ebpf/types.rs) |
| **Runtime reconciler** | Keeps one runtime per patch revision. Groups resolved hooks by ordered field offsets, creates or extends deployments, and returns one observation per handle. Inventory retries resolution for active revisions. [Runtime::reconcile](src/ebpf/mod.rs) |
| **Deployment** | Owns one loaded object for a layout and the receipts for its links. Writes field offsets and fills private tail-call slots before attachment. Verifies link and program identities, checks slots, and reads configured counters during inventory. [Deployment](src/ebpf/deployment.rs) |
| **Hook adapter** | Turns a resolved target and a loaded entry program into an owned BPF link using the hook-specific libbpf call. A uprobe uses the opened inode and resolved file offset. [Resolved::attach](src/ebpf/hooks.rs) |
| **Pin journal** | Optionally pins program arrays and links in a dedicated bpffs directory. Verifies ownership before cleaning up pins at startup or withdrawal. [Store](src/ebpf/pins.rs) |

### Deployment flow

`apply` stores a runtime and its plan result. The immediate `inventory`
refresh attempts activation. Later inventory polls reconcile the same
runtime and reuse deployments for layouts that are already loaded.

```mermaid
flowchart TD
    Apply["apply: accept revision and build plan"] --> Inventory["inventory: reconcile active runtime"]
    Inventory --> Resolve["Resolve hooks and group targets by field offsets"]
    Resolve -->|Usable target group| Layout{"Layout already loaded?"}
    Resolve -->|Target missing or plan failed| Inspect
    Layout -->|No| Load["Load selected BPF programs and maps"]
    Load -->|Loaded| Init["Write field offsets and verify tail-call slots"]
    Load -->|Load rejected| Inspect
    Init -->|Maps ready| Attach["Attach and verify new links"]
    Init -->|Map setup failed| Inspect
    Layout -->|Yes| Attach
    Attach --> Inspect["Inspect retained resources and publish observation"]
    Inspect -->|Next poll| Inventory
    Withdraw["remove: owned revision retired or withdrawn"] --> Drop["Clean optional pins and drop links before the object"]
```

A verified observation is `Monitoring` or `Enabled`, depending on mode.
The manager keeps the last verified revision while a replacement is pending
or has failed. On withdrawal, the manager confirms the handle is absent
after the handler removes it.

### Structure view

The handle identifies the revision in the registry. The runtime UUID
identifies one lifetime of that handle. A deployment is keyed by the
ordered field offsets for its layout. Hooks without specialization use an
empty offset list.

```mermaid
classDiagram
    direction TB
    class Runtime {
        id
    }
    class Receipt {
        target
        program_id
    }
    EbpfHandler *-- "0..*" Runtime : registry by handle
    Runtime *-- PatchSpec : BPF bytes and config
    Runtime *-- "0..1" Plan : successful plan result
    Runtime *-- "0..*" Deployment : by ordered field offsets
    Deployment *-- Object : loaded libbpf object
    Deployment *-- "0..*" Receipt : by resolved target key
    Receipt *-- Link : owns attachment
    Object *-- "0..*" Program : owns programs
    Object *-- "0..*" Map : owns maps
```

See [runtime ownership](#4-runtime-ownership-and-identity) for identifier
lifetimes and cleanup. The [YAML examples](#2-package-contract) below show
the inputs that feed planning, target resolution and map setup.

## 2. Package contract

A package contains a `manifest.yaml` and a compiled BPF ELF for each
variant. The [package parser](src/package.rs) passes the chosen artifact
bytes and native configuration to the handler. Attachment, map and mode
changes contribute to the revision fingerprint.

### Single uprobe inferred from the ELF

This monitor-only example uses the staged zlib observation object.

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2022-37434
  version: "1.2.0"
variants:
  - name: observe-inflate-header
    worker: ebpf
    mode: monitor
    artifact: artifacts/observe_inflate_header.bpf.o
    arch: x86_64
    counters: [would_block]
```

With `attach` omitted, the planner infers the uprobe from
`uprobe/libz.so.1:inflateGetHeader`. The target resolver opens that library
and the type and symbol resolver finds the function's file offset.
Inventory sums `would_block` at key zero across CPUs. The
[shipped zlib manifest](../cve-examples/CVE-2022-37434/manifest.yaml) also
includes a separate enforcement variant.

### Explicit hooks and one tail-call slot

This is the [mixed test manifest](tests/ebpf/manifest.yaml). Its artifact
defines three entry programs that share one loaded object.

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2099-0001
  version: "1"
variants:
  - name: mixed-test
    worker: ebpf
    mode: monitor
    artifact: mixed.bpf.o
    counters: [hits]
    attach:
      - type: uprobe
        program: dispatch
        library: libz.so.1
        symbol: inflateGetHeader
      - type: tc
        program: observe_ingress
        interface: lo
        direction: ingress
      - type: tracepoint
        program: observe_exec
        category: sched
        event: sched_process_exec
    tail_calls:
      - map: stages
        index: 0
        program: count_call
```

`attach` gives the planner the three programs that need links. The target
resolver supplies the library offset and the loopback interface index.
Deployment puts `count_call` in `stages[0]` before attaching `dispatch`.
The tail-call program runs through that slot and increments `hits`. The
TCX and tracepoint entries have independent links.

### Uprobe with DWARF field offsets

This example assumes a demo library exporting `read_count` and a matching
monitoring BPF object that defines `observe_read_count` and the `offsets` map.

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2099-0002
  version: "1"
variants:
  - name: observe-read-count
    worker: ebpf
    mode: monitor
    artifact: artifacts/read_count.bpf.o
    attach:
      - type: uprobe
        program: observe_read_count
        library: /opt/demo/librecord.so
        symbol: read_count
    structures:
      - name: record
        member: count
        map: offsets
        index: 0
```

`structures` tells the type resolver to read the byte offset of
`record.count` from the target library's embedded DWARF. Deployment writes
the offset as a `u32` in `offsets[0]` before attaching. Targets with the same
offset list share an object. A build with a different list gets its own
object and offset map. Each requested member must be a direct,
byte-addressable field with a constant location in uncompressed DWARF.

### Monitoring and enforcement

For staged rollout, declare `mode: monitor` or `mode: enforce` on **every**
variant of a native package. At least one monitor is required. The manager
filters by mode before checking conditions or reading an artifact. The
first supported match wins. Missing files and failed conditions never
select the other mode. Packages without mode declarations keep their
existing behavior and reject explicit overrides.

```mermaid
graph LR;
    A["Assign package"] --> M["Load monitor"];
    M -- Verified --> O["Monitoring"];
    O -- Explicit promotion --> E["Load enforcement"];
    E -- Verified --> B["Enabled"];
    B -- Request rollback --> R["Load monitor"];
    R -- Verified --> O;
    E -- Rejected --> F["Report error and keep monitor"];
    R -- Rejected --> G["Report error and keep enforcement"];
```

Use the [C policy API](include/da_rust_vp_policy.h) with parallel arrays of package IDs
and mode bytes. Each call replaces the entire assignment. Pass `0` for
the package default, `1` for monitoring or `2` for enforcement. The
original entry point applies defaults to all IDs. A mode-aware package
defaults to monitoring. Invalid bytes or conflicting duplicate IDs reject
the whole update. The caller must persist the desired mode and replay it
on restart. Direct enforcement assignments are allowed for replay.
Promotion requires an explicit policy update. There is no timer.

```c
#include "da_rust_vp_policy.h"

// Single-package assignment. Call with DA_VP_MONITOR to observe or roll back.
// Call with DA_VP_ENFORCE after reviewing the monitoring results.
bool set_zlib_mode(uint8_t mode) {
    const char *ids[] = {"CVE-2022-37434"};
    return da_rust_vp_set_policy_with_modes(ids, &mode, 1);
}
```

A successful call queues the assignment. The TUI (`vp-cli`) shows requested
mode in Policy and observed status in Instances. Check `ListPackages` for selection
errors and `ListInstances` for observed state. This excerpt from a `GetPolicy` response
shows an assignment requesting enforcement.

```json
{"policy":{"packages":["CVE-2022-37434"],"modes":{"CVE-2022-37434":"MODE_ENFORCE"}}}
```

The trusted monitoring ELF must export
`const volatile __u32 vp_monitor_only = 1;` in `.rodata`. The planner checks
this declaration against the mode before loading. It catches accidental
artifact swaps. Review every program including tail-call targets for
side effects. A marker cannot prove observation-only behavior.

Each mode has its own fingerprint, runtime, maps and counters. Sample
counters before switching. The manager continues reconciling the last
verified revision until the replacement verifies in its requested mode.
Both links can briefly be active. Enforcement starts at attachment and
ends at detachment. Confirm rollback by checking for `monitoring` **and**
the absence of the old enforcement instance. If cleanup fails, the old
link can still block. Use this transition only where overlap is safe.
Failed promotion from monitoring leaves the previous monitor running.
A fresh enforcement assignment has no implicit fallback.

## 3. Hook adapters and target discovery

`Hook::validate` checks the manifest hook against the BPF program's type
and section before the kernel load. `Hook::resolve` supplies the attachment
inputs below. `Resolved::attach` creates a BPF link for the entry program.

| Manifest hook | Target resolution and attachment |
| --- | --- |
| `uprobe` | Open an absolute ELF path or a SONAME in the agent's multiarch library directory. Resolve the function to a file offset, then attach to the opened inode with PID `-1`. Set `retprobe: true` for a return probe. |
| `kprobe` | Pass the configured kernel symbol to libbpf. Set `retprobe: true` for a return probe. |
| `tracepoint` | Validate the configured category and event against the ELF section and attach through that section. |
| `raw_tracepoint` | Attach by the configured event name. |
| `tc` or `tcx` | Resolve the interface index and set the TCX ingress or egress attach type before load. |
| `xdp` | Resolve the interface index and attach through a BPF link. |
| `cgroup` | Open the supplied cgroup path and attach using its file descriptor. |
| `section` | Let libbpf attach an eligible self-describing section such as fentry, fexit or LSM. |

For uprobes, the resolver opens each target in the agent's mount namespace.
The link binds to the opened file's device, inode and offset. Callers
mapping that inode can hit the probe. If a library update replaces the
inode, the reconciler can attach to the new file and retain the old link
until the revision is withdrawn.

## 4. Runtime ownership and identity

The [structure view](#structure-view) shows how a handle connects a
manager instance to the loaded object. The runtime ID identifies that
context even if individual kernel IDs change.

The manager tracks the assignment. The handler owns native resources.
The registry is a `BTreeMap<String, Runtime>` keyed by handle. Keep the
loaded object as the owner of its programs and maps. Receipts point to
them by name and record observed kernel IDs for verification.

| Identifier | Rule |
| --- | --- |
| `instance_id` | Manager-generated UUID for this tracking lifetime. Join to handler data through the handle. |
| `handle` | Deterministic `ebpf-<fingerprint>` for the exact revision. Repeated assignments reuse it. |
| `worker_internal_id` | Fresh runtime UUID when the handler accepts a new context. Stays the same when the handler adds another target to that runtime. |
| Native IDs | Program, map and link IDs identify kernel resources. The manager uses worker ownership for cleanup decisions. |

The manager clears ownership when the worker ID changes. A replacement
context must therefore receive a new ID. A new link within an existing
context keeps the same ID.

```rust
// Simplified ownership view. The key is the ordered list of field offsets.
struct Runtime {
    id: String,
    spec: PatchSpec,
    deployments: BTreeMap<Vec<u32>, Deployment>,
    plan: Result<Plan>,
}

struct Deployment {
    links: BTreeMap<String, Receipt>,
    object: libbpf_rs::Object,
}
```

The handler stages new links until every attachment in that batch verifies.
A failed batch releases its staged links. Previously retained links keep
their receipts and remain available for inspection.

### Ownership and restart behavior

With `VP_EBPF_PIN_ROOT` unset, links close when the worker exits. On restart,
the agent needs the desired assignment again. The new worker creates a new
runtime ID, resolves current targets and loads fresh programs and maps.

The optional [pin journal](src/ebpf/pins.rs) requires an absolute path to an
existing, dedicated bpffs directory owned by the agent UID with mode
`0700`. Only one worker may hold its exclusive lock. Keep the directory
and its parent under trusted administration. Do not share it with other
agents. Packages cannot choose pin paths.

| Operation | Behavior with the pin journal enabled |
| --- | --- |
| Verified deployment | Pin private program arrays first, then links. Report pin failures as degraded. |
| Explicit withdrawal | Verify the journal, remove only the runtime's pins and drop the live links before their object. |
| Agent exit without withdrawal | Pins can keep kernel resources alive after the process exits. Withdraw first if removal is required. |
| Startup | Check the boot ID, name format, kernel object IDs, link program IDs and array type before removing stale pins. Unknown entries or identity mismatches block cleanup and native registration. |

Startup uses cleanup and replay. There is a coverage gap before the
replacement is active. The worker does not adopt old handles, preserve
counters or guarantee continuous protection. Reuse the same directory
across restarts. Changing it can leave previous pins behind.

## 5. Apply, reconcile and remove

Register the worker through `PatchManager::register`. The handler runs
native operations through `spawn_blocking` and serializes them with the
registry lock.

| Method | Behavior |
| --- | --- |
| `worker` and `resolve_handle` | Return `ebpf` and the deterministic revision handle. |
| `apply` | Allocate a runtime UUID, store the plan result and accept the runtime. The next inventory performs the first load attempt. |
| `set_desired` | Identify the selected revisions and their last verified fallbacks for active reconciliation. Retiring handles remain visible for inspection. |
| `inventory` | Reconcile active runtimes and return an observation per tracked handle. Inspect retiring runtimes for cleanup decisions. |
| `remove` | Clean up the runtime's optional pins and drop its owned links and loaded objects. The manager confirms absence with inventory. |
| `start_incidents` | Reserved for event sources. The current worker reports counters through inventory. |

### Activation and failure handling

Plan validation opens the ELF in userspace and checks the selected programs,
hook compatibility and declared maps. Active inventory resolves targets
and groups them by the ordered field offsets. For each new layout, load the
selected programs, write the offsets and initialize and verify private tail
call slots before attaching entry programs.

Successful attachments are retained only after every new link in the batch
verifies. A failed load or attachment drops the staged resources for that
attempt. An already-owned deployment retains its earlier links. Kernel
attachment calls can take effect at different times, and dropping a link
ends its effect on subsequent calls.

### Inventory and repair

The manager polls every 10 seconds. Active inventory retries target
discovery, extends deployments to newly resolved targets and fills empty
slots in owned program arrays. It reports conflicting slots and checks
existing link receipts. A readout includes program, map and link IDs, slot
bindings and the sum of per-CPU counters at key zero.

An unresolved target can report `Pending`. Activation or validation
failures with no deployment report `Error`. Retained deployments with
activation or slot issues report `Degraded` when inventory can still
inspect them. Unavailable inspection reports `Unknown`. A successful
inventory snapshot that omits a tracked handle lets the manager report
`Missing`.

### Withdrawal

The manager retires a withdrawn package or a superseded revision whose
replacement verified in the requested mode. It calls `remove` after
confirming ownership and a readable worker identity. If pin cleanup fails,
the runtime remains tracked for retry. Successful removal drops the
registry entry and releases its links before the object. The manager
forgets the instance after inventory confirms it is absent.

### Updates and recovery

- Use the [manager's existing poll](src/poc.rs) every 10 seconds. Retry
  transient failures on subsequent polls. Keep permanent configuration
  failures visible until reassignment. A successful inventory with a
  missing handle triggers application only during assignment processing.
- On file replacement, verify the new attachment before retiring the old
  one. Retain old links while their inodes are mapped. If mapping visibility
  is incomplete, retain them until withdrawal. Record the discovery gap.
- The [withdrawal logic](src/patch.rs) compares native revision fingerprints
  so changes under the same variant name retire correctly.
  Keep the previous revision until the replacement verifies as `Monitoring` or `Enabled` for its mode.
  If overlap is unsafe, require a verified adapter swap or report a conflict
  and leave the previous deployment intact.
- On partial cleanup, retain the resources still needed by live entry points.
  Retry cleanup before releasing dependent maps. A failed package read or
  incomplete inspection never authorizes removal.
- Follow the [restart procedure](#ownership-and-restart-behavior). Existing
  worker IDs confer no deletion rights on a new manager.

### Verification

Run `cargo test --locked` after building the
[zlib package](../cve-examples/CVE-2022-37434/README.md). The privileged
tests below require an isolated x86-64 VM with tracefs, bpffs mounted at
`/sys/fs/bpf`, a loopback device
and BPF permissions. The mixed fixture attaches to loopback ingress,
a tracepoint and a private library copy. Run from `rust/`.

```sh
mkdir -p target
clang -target bpfel -I/usr/include/$(cc -dumpmachine) -g -O2 \
  -c tests/ebpf/mixed.bpf.c -o target/mixed.bpf.o
cargo test --locked --lib ebpf::tests::live_ -- --ignored --test-threads=1
```

## 6. Map lifecycle and tail calls

### Kernel execution flow

After deployment, the kernel invokes attached programs directly. The
manager stays outside the event path. The next inventory poll can read
counters that the programs updated during execution.

Maps belong to a loaded object and are shared by its programs that refer
to them. The loader preserves the artifact's compiled globals. After load,
deployment writes configured offsets and initializes private program
arrays before attaching entry programs.

A [tail call](https://docs.ebpf.io/linux/concepts/tail-calls/) is an in-kernel
transfer between compatible programs. It requires a caller compiled with
`bpf_tail_call` and a [program array](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_PROG_ARRAY/).
The handler configures the destination. It cannot insert a call into an
arbitrary running program.

```mermaid
graph LR;
    U["zlib entry uprobe"] --> E["dispatch"];
    E --> C{"Tail call via stages slot 0"};
    C -- Success --> P["count_call increments hits"];
    C -- Miss or limit reached --> F["dispatch returns to caller"];
    T["Loopback TCX ingress"] --> I["observe_ingress"];
    S["Exec tracepoint"] --> O["observe_exec"];
```

- The plan checks that the slot belongs to a `BPF_MAP_TYPE_PROG_ARRAY`,
  is in bounds, is declared once and names a program with a matching
  caller program type.
- Deployment writes the target program FD into the slot and verifies its
  program ID on readback. The loaded object retains the map for the chain's
  lifetime, with optional pinning for the private array.
- On a successful tail call, execution continues in `count_call`. On a
  miss, `dispatch` takes the fallback defined in the BPF artifact. The
  TCX and tracepoint entries are independent of that chain.

## 7. Health, data and incidents

Return a complete inventory keyed by handle. Include program IDs, resolved
targets, native attachment identities, map IDs, slot indices, observed target
program IDs and diagnostics in `Observation.extended_info`.

| Status | Meaning |
| --- | --- |
| `Pending` | Accepted and waiting for a required target. |
| `Monitoring` | Observation hooks and slots verified. No enforcement claimed. |
| `Enabled` | Enforcement hooks and slot bindings verified. |
| `Degraded` | Partial coverage, lost attachment or changed slot. |
| `Error` | Unsupported configuration, rejected load or failed activation. |
| `Unknown` | Inspection failed. Preserve existing resources. |
| `Missing` | A successful inventory omitted the handle. |

The manager compares the observed status with the requested mode before
retiring a previous revision. Only `Enabled` instances qualify for enforcement
incidents. A tracing program by itself does not prove enforcement.

### Example observation

In `vpcli`, press `6`, select an eBPF patch and press Enter to see its
deployments, links, programs, maps, tail calls, counters and inspection
errors. Press `i` on an existing patch or instance row to open the same
inventory directly.

Illustrative worker output for the zlib instance. The manager adds the
instance ID and check timestamp to its [patch report](vp-state.md).

```json
{
  "status": "enabled",
  "worker_internal_id": "42f0f8c6-7a3c-46b0-b250-612bf0c71aef",
  "error": null,
  "extended_info": {
    "deployments": [{
      "layout": [],
      "programs": [{"name": "deny_header", "id": 142, "type": "Kprobe"}],
      "attachments": [{
        "hook": {"type": "uprobe", "program": "deny_header", "library": "libz.so.1",
                 "symbol": "inflateGetHeader", "retprobe": false},
        "program_id": 142, "link_id": 351, "device_inode": [2049, 184521],
        "file_offset": 67616, "ifindex": null
      }],
      "maps": [{"id": 87, "name": "interventions", "type": "PercpuArray", "max_entries": 1}],
      "tail_calls": [],
      "counters": {"interventions": 27}
    }]
  }
}
```

- **State.** Inspect native resources through retained references and
  adapter queries. A loaded program alone does not prove attachment.
  Report missing optional statistics separately from enforcement failures.
- **Data.** Read only approved map names, keys and value types. For the
  zlib counter sum key zero across possible CPUs. Treat map replacement
  as a new counter epoch. Keep raw keys, process data and arbitrary map
  contents out of reports. Cap diagnostic collections and report omitted
  counts. Inspect every required binding even when output is truncated.
- **Logging.** The manager logs each changed observation. Compare health,
  target identity and errors separately from changing counters for log
  emission. Continue refreshing counters in the latest report.
- **Incidents.** For artifacts with a documented event ABI, decode ring
  or perf buffer records against the active runtime generation. Snapshot
  the subscribed target and forward supported actions to the existing
  [incident reporter](src/incident.rs). Track lost records. A counter
  increment alone cannot identify a process or establish an exploit.

## 8. Trust boundary and delivery

Only load reviewed objects from authenticated assignments. Verify artifact
integrity against a trusted digest and restrict approved hooks, target scopes
and map access before enabling native loading. The example archive's mock
checksum cannot authenticate a publisher. Grant only capabilities needed
by enabled adapters. Report verifier and permission failures explicitly.
Never silently downgrade enforcement or broaden target scope.

| Stage | Deliverable | Acceptance checks |
| --- | --- | --- |
| 1. Planning | Optional manifest fields, fingerprinting, loader inspection and static adapter dispatch | Existing packages parse unchanged. Reject unknown programs, conflicting selectors and unsupported hooks before attachment. Configuration changes produce distinct handles. |
| 2. Native lifecycle | Feature-gated Linux worker, registry, uprobe adapter and inventory | Run the zlib harness in an isolated VM. Separately test system-wide attachment with callers started before and after activation, late loading, duplicate paths, target replacement and withdrawal. |
| 3. Composition | Mixed programs, private program arrays and typed counter reporting | Verify a successful tail call, fallback on a missing slot, incompatible target rejection, rollback after a later hook fails and independent removal of two instances. |
| 4. Additional adapters | Per-family discovery, inspection and cleanup | Exercise target loss, foreign-resource conflict, same-variant upgrade, interrupted removal and restart. Require recovery tests before enabling persistent hooks or shared dispatchers. |

For the zlib behavioral check, expect registration results of `0`, `-2`
and `0` before, during and after attachment. Ordinary decompression must
continue to succeed. A kernel rejecting register writes must never report
the patch as enabled.

## 9. Worked example from assignment to removal

Follow one [CVE-2022-37434 package](../cve-examples/CVE-2022-37434/manifest.yaml)
through a single call to `inflateGetHeader`. The [C harness](../cve-examples/CVE-2022-37434/tests/test_inflate_header.c)
runs the complete load, attach, call, inspect and detach cycle today.
The Rust integration test uses both objects and a private library copy. Kernel IDs in the trace are illustrative.

### Run the example

From the repository root in an isolated x86-64 Linux VM, use the
[build prerequisites](../cve-examples/CVE-2022-37434/README.md#build-and-package)
and a patched zlib. No vulnerable input is needed.

```sh
cd cve-examples/CVE-2022-37434
make test package
tar -tzf ../CVE-2022-37434.tar.gz
```

The archive contains `manifest.yaml` and two objects under `artifacts/`,
`observe_inflate_header.bpf.o` and `deny_inflate_header.bpf.o`.
Run `make test-live` in that directory with BPF and uprobe privileges.
The harness attaches only to its own PID. The recorded Ubuntu 7.0.0-44
guest run produced these lines.

```text
inflateGetHeader returned 0
inflateGetHeader returned 0
would_block: 1 (expected 1)
inflateGetHeader returned 0
inflateGetHeader returned 0
inflateGetHeader returned -2
interventions: 1 (expected 1)
inflateGetHeader returned 0
```

The first and last calls prove that registration works before attachment
and after removal. Monitoring preserves header capture. During enforcement the header stays
untouched. In both modes a gzip stream still decompresses to `hello`, both with
and without a metadata request.

### Follow the data

```mermaid
sequenceDiagram
    participant M as Patch Manager
    participant H as EbpfHandler
    participant K as Kernel
    participant Z as Application and zlib
    M->>H: Assign package in default monitor mode
    H->>K: Attach observe_header with would_block map
    Z->>K: Enter inflateGetHeader with valid stream
    K-->>Z: Count call and preserve arguments
    Z->>Z: Return Z_OK to caller
    M->>H: Poll inventory
    H-->>M: Monitoring with count 1
    M->>H: Explicitly promote to deny-inflate-header
    H->>H: Resolve libz and check register writes
    H->>K: Load deny_header and interventions map
    H->>K: Attach to inflateGetHeader at offset 0x10820
    H->>H: Retain object and link under the handle
    M->>H: Inventory
    H->>K: Verify link and read counter
    H-->>M: Enabled with count 0
    M->>H: Retire verified monitor handle
    Z->>K: Enter inflateGetHeader with valid stream
    K->>K: Clear first argument and increment key 0
    K-->>Z: Resume original function with null stream
    Z->>Z: Return Z_STREAM_ERROR to caller
    M->>H: Next inventory poll
    H->>K: Read and sum per CPU values
    H-->>M: Enabled with count 1
    M->>H: Withdraw owned handle
    H->>K: Detach link then release object
    M->>H: Confirm absence in inventory
    H-->>M: Handle absent
```

### 1. Package parser to handler

After promotion the assignment selects enforcement. The parser reads the selected
artifact into memory. These are the [PatchSpec](src/package.rs) values
with the binary and digest abbreviated.

```yaml
package_id: CVE-2022-37434
version: "1.2.0"
mode: enforce
variant: deny-inflate-header
patch_id: CVE-2022-37434-deny-inflate-header
worker: ebpf
artifact: "<deny_inflate_header.bpf.o bytes>"
fingerprint: "<revision SHA-256>"
```

The handler prefixes the full fingerprint with `ebpf-` to form the handle.
The manager sees no existing context for that handle and calls `apply`.
A different build can change the fingerprint even when the CVE ID stays fixed.

### 2. Open object and resolve the target

The manifest explicitly binds the entry to the same target as its ELF section. These values come from different sources.

| Source | Data received by the planner |
| --- | --- |
| ELF program | `deny_header`, type `KPROBE`, section `uprobe/libz.so.1:inflateGetHeader` |
| ELF map | `interventions`, type `PERCPU_ARRAY`, one entry, 4-byte key and 8-byte value per CPU |
| Host file lookup | `/usr/lib/x86_64-linux-gnu/libz.so.1.3`, device `259:2`, inode `13502902` |
| Symbol resolution | `inflateGetHeader` at virtual address `0x10820` in the executable segment |
| Required capability | The kernel must allow the probe to modify the first argument register. Verify through a capability check and actual program load. |

The file identity above was observed on the development host. Resolve it
again on each target. In this build the segment starts at virtual address
and file offset `0x2000`, so the probe offset is
`0x2000 + (0x10820 - 0x2000) = 0x10820`. The handler can delegate this
translation to libbpf by passing the symbol name with zero additional offset.

### 3. Plan and activate

On a capable host, the planner produces these decisions. The
agent uses system-wide scope for this approved inode. The harness uses
`getpid()` instead.

```yaml
selected_programs: [deny_header]
attachments:
  - program: deny_header
    kind: uprobe
    device: "259:2"
    inode: 13502902
    file_offset: 67616
    pid: -1
map_actions: []
tail_calls: []
```

An empty map action list uses the object's default zero-initialized counter.
The loader creates the map and program together. Only after successful
loading does the adapter attach the program. The registry retains the
object and receipt. The manager receives `Enabled` after verification.

### 4. Inspect the same instance over time

Assume one valid registration call and no other traffic. The
inventory returns the following changes for the same handle and runtime ID.

| Checkpoint | Live resources | Observed data | Manager result |
| --- | --- | --- | --- |
| Before assignment | None | Handle absent | Apply on assignment |
| After verification | Link 351 points to program 142, map 87 | Key 0 sums to 0 | `Enabled` |
| After one call | Same link, program and map | Example CPU values `[0, 1]` sum to 1 | `Enabled` |
| After withdrawal | Owned link detached and object released | Handle absent from complete inventory | `Missing`, then forget instance |

The [observation format](#example-observation) carries these IDs and the
aggregate counter. A changed count updates telemetry without creating a
new patch instance. Read the last sample before releasing the map if a
final count is required.

### 5. Compare failure paths

| Condition | Decision and observable outcome |
| --- | --- |
| No matching library at initial discovery | Keep the context `Pending`. Retry discovery on the next poll. |
| Library present but register writes unsupported | Report `Error` for enforcement and retain the previously verified monitor. The Ubuntu 6.17.0-1033 guest rejected the context write during load. |
| Link disappears while the library is still present | Report `Degraded`, repair the attachment and verify the new link before returning to `Enabled`. Keep the runtime ID. |
| Inventory temporarily unavailable | Report `Unknown`. Preserve owned resources until inspection succeeds. |
