# Native eBPF patch handler

**Linux agent architecture and implementation** · Worker `ebpf`

The handler deploys a trusted, compiled BPF object for each selected patch
revision. It tracks the programs, hooks, maps and data that belong to that
revision, verifies the deployment on each manager poll and removes only
resources it owns. Once attached, programs execute in the kernel without a
round trip to the agent.

The [native Rust worker](src/ebpf/mod.rs) is opt-in. From `rust/`, build with
`cargo build --locked --features native-ebpf --lib`. The [launcher](src/poc.rs)
registers it independently of Tetragon. Default builds preserve the previous
dependencies. Use trusted, locally staged packages only. Enabling this feature
allows a selected package to load privileged kernel programs.

### Implementation boundary

- [Hook adapters](src/ebpf/hooks.rs) use owned BPF links. Supported manifest
  types are `uprobe`, `kprobe` (both accept `retprobe: true`), `tracepoint`,
  `raw_tracepoint`, `tc` / `tcx` (TCX links), `xdp`, `cgroup` and `section`.
  Use `section` for self-describing fentry, fexit and LSM hooks. No legacy
  TC filter or foreign program-array adoption is attempted.
- [Deployment](src/ebpf/deployment.rs) autoloads selected programs, wires
  private tail calls and repairs empty slots. Kernel BTF relocations use
  libbpf CO-RE. Actual load and attachment determine kernel support.
- [Target resolution](src/ebpf/types.rs) handles native x86-64 and AArch64
  ELF files. Use an absolute path or the agent's multiarch library directory.
  Inode discovery is local to the agent's mount namespace.
- For explicit field resolution use `structures` entries such as
  `{name: record, member: count, map: offsets, index: 0}`. Each direct member
  needs a constant byte offset in embedded, uncompressed DWARF. The worker
  writes offsets to private u32 arrays before attachment. Different ordered
  offsets select separate loaded objects within one revision. External debug
  files and bitfields are outside this implementation.
- Use [mode selection](#monitoring-and-enforcement) for staged rollout. `counters` lists
  per-CPU u64 array names to sum at key zero. Reports use
  `report.extended_info.deployments`. Event streaming and shared dispatchers
  are future design targets. By default live objects are process-owned.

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

A successful call queues the assignment. The read-only `vpcli` shows requested
mode in Policy and observed status in Instances. Check `dump packages` for selection
errors and `dump patches` for observed state. The following `dump policy`
example requests enforcement.

```json
{"policy":{"packages":["CVE-2022-37434"],"modes":{"CVE-2022-37434":"enforce"}}}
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

### Verification

Run `cargo test --locked --features native-ebpf` after building the
[zlib package](../cve-examples/CVE-2022-37434/README.md). The privileged
tests below require an isolated x86-64 VM with tracefs, bpffs mounted at
`/sys/fs/bpf`, a loopback device
and BPF permissions. The mixed fixture attaches to loopback ingress,
a tracepoint and a private library copy. Run from `rust/`.

```sh
mkdir -p target
clang -target bpfel -I/usr/include/$(cc -dumpmachine) -g -O2 \
  -c tests/ebpf/mixed.bpf.c -o target/mixed.bpf.o
cargo test --locked --features native-ebpf --lib ebpf::tests::live_ -- --ignored --test-threads=1
```

## 1. Architecture

For a runnable example, [trace one zlib call through the complete lifecycle](#9-worked-example-from-assignment-to-removal).

**Follow a patch through the system.** Start with the [deployment sequence](#deployment-sequence)
to see who calls whom. The [component view](#component-view) shows the
dependencies. The [structure view](#structure-view) shows what survives
after deployment. The [lifecycle flows](#5-apply-reconcile-and-remove)
cover retries, repair and removal.

### Component view

Each selected variant supplies one ELF artifact. A runtime can load that
artifact once per distinct set of resolved field offsets. An object can contain several
programs of different types and shared maps. One entry program may attach to
multiple targets. A program reached only by tail call needs no direct hook.

Arrows show which component uses another. The manager addresses the
handler through `PatchHandler`. Only the handler coordinates deployment.

```mermaid
graph LR;
    M["Patch Manager"] -- Reads package --> Y["Package parser"];
    M -- PatchHandler calls --> H["EbpfHandler"];
    H -- Plans --> P["Deployment planner"];
    H -- Opens and loads --> L["ELF loader"];
    H -- Activates and repairs --> E["Deployment execution"];
    H -- Polls --> I["Reconciler"];
    E -- Resolves and attaches --> A["Hook adapters"];
    E -- Initializes --> W["Maps and tail calls"];
    E -- Records ownership --> R["Resource registry"];
    I -- Reads ownership --> R;
    I -- Inspects targets --> A;
    I -- Checks slots and counters --> W;
    L --> K["Linux kernel"];
    A --> K;
    W --> K;
```

Deployment execution is a responsibility of `EbpfHandler`. The planner
has no kernel side effects. The registry stores live resources, while
the reconciler checks them against the kernel.

| Component | Responsibility |
| --- | --- |
| Handler | Implement `worker`, `resolve_handle`, `apply`, `inventory` and `remove`. Serialize changes per handle. |
| ELF loader | Open trusted bytes with `libbpf-rs`. Enumerate programs, sections, maps and BTF before loading. Apply load options, then load selected programs together to preserve shared maps. |
| Deployment planner | Match named programs to entry hooks and tail-call slots. Validate dependencies and required kernel capabilities before activation. |
| Hook adapters | Use static Rust dispatch by hook kind and expected attach type. Each adapter resolves targets, prepares load options, attaches, inspects and detaches. |
| Map and tail-call wiring | Initialize owned maps, populate program arrays and verify each required slot before exposing entry programs. |
| Resource registry | Track object and map references, program IDs, slot bindings and adapter-specific ownership receipts by patch handle. |
| Reconciler | Compare desired targets with kernel state, repair missing resources and publish health through the manager's inventory poll. |

### Deployment sequence

This is the first successful assignment of a new revision. The manager
checks inventory before applying it. The handler checks kernel state again
after attachment. Acceptance creates ownership. Verification establishes
readiness for the selected mode.

```mermaid
sequenceDiagram
    participant M as Patch Manager
    participant H as EbpfHandler
    participant L as ELF loader
    participant A as Hook adapters
    participant P as Planner
    participant R as Registry
    M->>M: Parse YAML and read selected ELF bytes
    M->>H: Resolve handle and request inventory
    H->>R: Look up handle
    R-->>H: No context
    H-->>M: Complete inventory omits handle
    M->>H: Apply PatchSpec and handle
    H->>R: Reserve context and runtime ID
    H->>L: Open ELF bytes in userspace
    L-->>H: OpenObject with programs and maps
    H->>A: Resolve targets and capabilities
    A-->>H: Target identities and load requirements
    H->>P: Supply spec, metadata and resolved targets
    P-->>H: DeploymentPlan
    H->>L: Select programs and load object
    L-->>H: Loaded object
    H->>R: Retain object and maps
    H->>H: Initialize maps and verify tail call slots
    H->>R: Record slot bindings
    loop Each required entry and target
        H->>A: Attach loaded program
        A-->>H: Native receipt
        H->>R: Retain receipt
    end
    H-->>M: Accepted
    M->>H: Refresh inventory
    H->>R: Read expected bindings
    H->>A: Verify live hooks and program identities
    H->>H: Verify map bindings and collect counters
    H-->>M: Monitoring or Enabled observation for handle
    M->>M: Update PatchInstanceReport
```

For the mixed object in section 2, the loader selects three programs.
The handler places `inspect_packet` in `stages[0]` before attaching
`ingress_entry` to TC ingress. It attaches `observe_exec` independently
to the tracepoint. The result is **one object, three programs, two
attachments and one tail-call binding**.

### Structure view

The upper half shows transient deployment inputs. The lower half shows
the retained state. An arrow labeled **owns** means the parent controls
the resource lifetime. A **references** edge identifies a relationship
without transferring ownership.

```mermaid
graph LR;
    Y["Manifest and ELF bytes"] --> S["PatchSpec"];
    S -- Artifact bytes --> O["OpenObject"];
    S -- Typed configuration --> P["DeploymentPlan"];
    O -- Borrowed metadata --> P;
    T["Resolved targets and capabilities"] --> P;
    O -- Consumed by load --> L["Loaded object"];
    P -- Selects programs --> L;
    P -- Defines expected bindings --> D["Desired deployment"];
    M["PatchInstance"] -- Worker handle --> R["Resource registry"];
    R -- Owns one context per handle --> C["EbpfRuntimeContext"];
    C -- Retains --> D;
    C -- Owns when loaded --> L;
    C -- Owns --> A["Attachment receipts"];
    C -- Tracks --> B["Tail call bindings"];
    L -- Owns --> F["Programs"];
    L -- Owns --> G["Maps"];
    A -- References --> F;
    B -- References --> F;
    B -- References --> G;
```

| Value | Content and lifetime |
| --- | --- |
| `PatchSpec` | The package parser supplies the selected variant, artifact bytes, fingerprint and typed configuration. Retained for the assignment. |
| `OpenObject` | libbpf's parsed ELF before kernel loading. Borrow its program and map metadata directly. No separate `ElfInventory` copy. |
| `DeploymentPlan` | Decisions for one attempt. Names of selected programs, resolved attachments, load options, map actions and slot assignments. No live kernel handles. |
| `EbpfRuntimeContext` | Live ownership records and inspection state for one patch handle. Survives individual link repairs. |
| `Observation` | Serializable health and bounded diagnostics for the manager. Contains no live file descriptors. |

The planner operates on borrowed metadata and typed inputs. It does not
parse YAML, perform target discovery or mutate kernel state. The handler
uses one open object for validation and opens a fresh copy from the retained
bytes for each layout that needs loading. The planner keeps only decisions.

## 2. Package contract

The feature-gated [parser](src/package.rs) accepts typed native configuration.
The example below shows a fictional mixed object.

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2099-0001
  version: "1.0.0"
variants:
  - name: inspect-traffic
    worker: ebpf
    artifact: artifacts/inspect.bpf.o
    attach:
      - program: ingress_entry
        type: tc
        interface: eth0
        direction: ingress
      - program: observe_exec
        type: tracepoint
        category: sched
        event: sched_process_exec
    tail_calls:
      - map: stages
        index: 0
        program: inspect_packet
```

- With explicit configuration, attach only listed entry programs. Load
  referenced tail-call targets even when they have no independent hook.
  Disable autoload for unrelated programs before loading the object.
- Preserve existing packages by inferring an entry for a single unambiguous,
  self-describing program. Require explicit bindings for multi-program objects.
- Include normalized attachment and slot configuration in the fingerprint
  when supplied. Changing only a target must trigger reconciliation.
  Keep resolved runtime identities in the registry.

Map configuration and telemetry are opt-in. For an owned, writable
configuration map, accept only typed key/value initializers supported by the
worker. Validate sizes, bounds and map type before applying them. Preserve
ELF defaults otherwise. Reject unexpected fields and eBPF configuration on
other workers. Deploy parser support before distributing extended manifests.

## 3. Hook adapters and target discovery

The following examples illustrate the extension points. Each adapter defines
its target identity and cleanup procedure. A receipt can hold a BPF link or
another native handle, such as a legacy TC filter identifier.

| Hook family | Target and attachment options |
| --- | --- |
| Uprobe, uretprobe | Library or executable, device, inode, function offset and PID scope |
| Kprobe, kretprobe | Kernel or module symbol, offset where supported, entry or return |
| Tracepoint, raw tracepoint | Event name and category where applicable |
| Tracing, LSM | BTF target, attach type and kernel capabilities |
| TC, TCX | Network namespace, interface index, direction and filter or link identity |
| XDP | Network namespace, interface index and mode |
| Cgroup | Cgroup identity, attach type and flags |

Use [libbpf section conventions](https://docs.kernel.org/bpf/libbpf/program_types.html)
where sufficient. A section such as `tc` does not identify an interface.
Never attach all programs blindly. Reject an unsupported required hook or
ambiguous target before installing any entry point.

Dispatch on a typed `HookKind` enum. Each adapter implements five operations.

| Operation | Contract |
| --- | --- |
| `resolve` | Return distinct targets in the approved scope. Distinguish absence from access or discovery failure. |
| `prepare` | Supply pre-load requirements such as BTF target, expected attach type and supported options. |
| `attach` | Bind a loaded program to one target and return an owned receipt. |
| `inspect` | Check the live target and bound program against the receipt. Distinguish missing, mismatched and unobservable state. |
| `detach` | Remove only the verified binding. Treat confirmed absence as success. Retain the receipt on error. |

Deduplicate by program, adapter, resolved target identity and effective
options. For network devices include namespace identity and interface index.
For uprobes resolve the symbol to a file offset, hold the file open through
attachment and recheck its identity afterward. Identical paths in different
namespaces may resolve to different inodes.

**Example — zlib.** The existing object declares
`uprobe/libz.so.1:inflateGetHeader`. Resolve approved Linux x86-64 host
builds. Attach with PID `-1` for system-wide coverage of that inode.
[Uprobes match by inode and offset](https://docs.kernel.org/trace/uprobetracer.html).
Existing and future processes hit the probe on subsequent calls. Process
startup monitoring is unnecessary for a covered file. Container-private
copies need separate discovery. Static copies and earlier registrations
remain outside this example's coverage.

The probe clears the stream argument so zlib returns `Z_STREAM_ERROR`.
This also denies legitimate metadata registration. Validate the ABI and
writable register support. The standalone harness succeeded on Ubuntu
7.0 and failed verification on 6.17. Its PID-scoped test does not establish
system-wide deployment.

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
| `worker_internal_id` | Fresh runtime UUID when the handler accepts a new context. Stable across link repair and target changes. |
| Native IDs | Program, map and link IDs can change during repair. Never use them alone to authorize cleanup. |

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

Record each successful mutation before attempting the next operation.
Retain enough target identity and prior state to undo the operation.
An exclusive hook requires a registry-wide conflict check across handles.
Never remove a shared parent resource such as an existing TC qdisc.

## 5. Apply, reconcile and remove

Register the worker through `PatchManager::register`. Keep the existing
`PatchHandler` methods. Use a serialized worker queue for native operations
so libbpf work does not block the agent's async loop. Once accepted, finish
or roll back an operation even if the requesting future is cancelled.

| Method | Behavior |
| --- | --- |
| `worker` / `resolve_handle` | Return `ebpf` and the deterministic handle. |
| `apply` | Accept the revision, allocate its runtime ID and validate the plan. The immediate inventory refresh performs the first load attempt. |
| `set_desired` | Repair the selected revision and its last verified fallback. Retiring handles remain visible for inspection. |
| `inventory` | Reconcile tracked contexts and return one observation per handle. A complete snapshot omits only confirmed absent handles. |
| `remove` | Mark the context retiring before cleanup. Never reattach during retirement. Confirm absence before dropping the context. |
| `start_incidents` | Reserved for event sources. The current worker reports counters through inventory. |

### Activation and failure handling

```mermaid
graph LR;
    A["Accept desired revision"] --> B["Open ELF and resolve targets"];
    B -- Absent --> C["Pending"];
    C -- Next poll --> B;
    B -- Ready --> D["Build and validate plan"];
    B -- Invalid --> X["Error"];
    D -- Unsupported --> X;
    D -- Valid --> E["Load selected programs and maps"];
    E -- Loaded --> F["Initialize maps and wire slots"];
    F -- Verified --> G["Attach entry programs"];
    G -- Attached --> V["Verify all required resources"];
    V -- Enforcement --> H["Enabled"];
    V -- Observation --> W["Monitoring"];
    E -- Failure --> R["Undo new resources in reverse order"];
    F -- Failure --> R;
    G -- Failure --> R;
    V -- Confirmed mismatch --> R;
    V -- Cannot inspect --> U["Unknown and retain resources"];
    R -- Cleanup complete --> X;
    R -- Cleanup incomplete --> Q["Retain receipts and retry cleanup"];
```

### Inventory and repair

The manager polls every 10 seconds. A complete snapshot with no matching
handle means `Missing`. An inspection failure means `Unknown`.

```mermaid
graph LR;
    A["Inventory poll"] --> B["Read tracked context"];
    B -- Retiring --> C["Inspect cleanup progress only"];
    B -- Waiting for target --> D["Retry target discovery"];
    B -- Active --> E["Inspect hooks and tail call slots"];
    E -- Healthy --> F["Sample approved map data"];
    E -- Unobservable --> G["Unknown and preserve resources"];
    E -- Drift --> H["Mark Degraded"];
    H --> I["Plan repair of affected bindings"];
    I -- Repaired --> J["Verify repaired bindings"];
    I -- Conflict --> K["Keep healthy bindings and report conflict"];
    J -- Verified --> F;
    J -- Still degraded --> K;
    D --> L["Resume activation when ready"];
    C --> M["Return observation by handle"];
    L --> M;
    F --> M;
    G --> M;
    K --> M;
```

### Withdrawal

Withdrawal applies to every tracked state. The manager checks ownership
before calling `remove`. A retiring context cannot start a new repair.

```mermaid
graph LR;
    A["Withdrawal or verified replacement"] --> B["Refresh inventory"];
    B -- Confirmed absent --> Z["Forget manager instance"];
    B -- Ownership unverified --> X["Preserve resources and report"];
    B -- Inspection unavailable --> Y["Wait for inventory"];
    B -- Owned and present --> C["Mark context retiring"];
    C --> D["Detach owned entry points"];
    D -- Detached --> E["Release owned slots then maps and object"];
    D -- Failure --> R["Retain remaining receipts and retry"];
    E -- Failure --> R;
    E -- Complete --> F["Drop runtime context"];
    F --> G["Manager confirms absence in inventory"];
    G -- Missing --> Z;
    G -- Unconfirmed --> Y;
```

### Lifecycle rules

1. **Prepare.** Derive a stable handle from the worker and fingerprint.
   Retain accepted pending handles for retries. The manager calls `apply`
   only for missing handles. Reuse healthy resources on later passes.
2. **Activate.** Prepare dependencies before attaching entries. Enable only
   after all required bindings verify. Separate kernel attachment operations
   can become visible at different times. Rollback cannot undo earlier events.
3. **Repair.** Reconcile on inventory polls. Preserve healthy bindings during
   partial failures. Stage replacements before retiring old resources where
   supported. Report conflicts instead of overwriting another owner's hook.
4. **Withdraw.** Stop retries for any withdrawn handle, including pending and
   degraded instances. Detach entry points first. Release private maps and
   program references afterward. Retain failed cleanup records for retry.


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

## 6. Map lifecycle and tail calls

### Kernel execution flow

After deployment, the kernel invokes attached programs directly. The
manager stays outside the event path. The next inventory poll can read
counters that the programs updated during execution.

Keep maps private to the object by default. Initialize configuration after
load and before activation. Configure read-only globals before load.
Use one loaded map for every program in the same object that references it.
Reusing a map across revisions requires an explicit compatible schema,
ownership agreement and retention policy. Reject undeclared reuse.

A [tail call](https://docs.ebpf.io/linux/concepts/tail-calls/) is an in-kernel
transfer between compatible programs. It requires a caller compiled with
`bpf_tail_call` and a [program array](https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_PROG_ARRAY/).
The handler configures the destination. It cannot insert a call into an
arbitrary running program.

```mermaid
graph LR;
    T["TC ingress"] --> E["ingress_entry"];
    E --> C{"Tail call via stages slot 0"};
    C -- Success --> P["inspect_packet"];
    C -- Miss or limit reached --> F["Caller fallback"];
    P --> V["TC verdict"];
    F --> V;
    S["Exec tracepoint"] --> O["observe_exec"];
```

- Validate `BPF_MAP_TYPE_PROG_ARRAY`, slot bounds, unique assignments and
  target compatibility with the caller's program type and attach context.
  The tracepoint program above is independent of the TC chain.
- Write the target program FD into the slot and verify its program ID on
  readback. Retain a userspace map reference or pin for the chain's lifetime.
- Successful transfers never return to the caller. The artifact must define
  a safe fallback for failed calls. Test that path explicitly.
- To join an existing dispatcher, require an explicit shared-map reference
  and a delegated slot. Verify map identity, compatibility and ownership
  before updates. Coordinate writers and restore the previous binding on
  withdrawal only if the slot still belongs to this handle. Default to private
  maps until a shared ownership protocol exists.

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
