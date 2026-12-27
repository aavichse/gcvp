# gc-detection-agent · Virtual patch manager

**Linux POC** · In memory · Tetragon v1.8.0 · [Run the demo](../../agents/detection/vp-poc.md)

**Policy updates can apply patches. The worker checks handler health and patch status every 10 seconds.**

## 1. Runtime architecture

```mermaid
graph TD
    subgraph Agent [gc-detection-agent]
        C["CJR dispatcher"] -->|FFI| R["command.rs"]
        R -->|Direct call| V["VP Control · apply_policy"]
        S["gRPC server"] -->|Direct call| V
        V -->|VpPolicy| W["Tokio watch channel"]
        W -->|Policy change| M["PatchManager"]
        T["10-second timer"] -->|Refresh status| M
        M -->|Requested CVE IDs| L["package.rs"]
        L -->|PatchSpec| M
        M -->|Owns| I["Instances by revision fingerprint"]
        M -->|Select by worker| H["TetragonHandler"]
        M -->|Select by worker| E["EbpfHandler"]
        H --> G["TetragonClient"]
    end
    A["Aggregator"] -->|vp-set-policy| C
    RPC["Local client"] -->|ApplyPolicy via vp.grpc.sock| S
    D["CVE packages in storage/vp"] -->|Manifest and artifact| L
    G -->|gRPC over Unix socket| TG["Tetragon daemon"]
```

| Source | Responsibility |
| --- | --- |
| [CJR adapter](../agents/detection/rust/src/command.rs) · [gRPC adapter](../agents/detection/rust/src/grpc/service.rs) | Convert each request into a Rust `VpPolicy` |
| [VP Control](../agents/detection/rust/src/policy.rs) · [worker](../agents/detection/rust/src/vp.rs) | Publish the latest assignment, schedule work and cancel on shutdown |
| [package.rs](../agents/detection/rust/src/package.rs) | Validate the local manifest, select a variant and hash the artifact |
| [patch.rs](../agents/detection/rust/src/patch.rs) | Own instances, handler registrations, subscriptions and cached health |
| [ebpf/mod.rs](../agents/detection/rust/src/ebpf/mod.rs) | Manage native eBPF deployments and check the registry |
| [tetragon/mod.rs](../agents/detection/rust/src/tetragon/mod.rs) | Render policy YAML and translate inventory into observations |
| [tetragon/client.rs](../agents/detection/rust/src/tetragon/client.rs) · [protobuf](../agents/detection/rust/tetragon.proto) | Allow 5 s for connection and each unary RPC. Keep `GetEvents` open because Tetragon may delay response headers until the first matching event. |
| [tetragon/events.rs](../agents/detection/rust/src/tetragon/events.rs) | Subscribe to verified targets and report matching events |

The VP worker awaits eBPF registration first when native support is enabled,
then Tetragon registration. It starts gRPC and processes the latest policy
after these attempts finish. Only initialized handlers receive subscriptions
and participate in variant selection. Shutdown can cancel a pending RPC.

## 2. In-memory model

```mermaid
classDiagram
    direction TB
    class VpPolicy {
        +Vec~String~ packages
    }
    class PatchManager {
        +register(handler)
        +process()
        +refresh_status()
    }
    class PatchHandler {
        <<trait>>
        +worker()
        +init()
        +check_health()
        +resolve_handle(spec)
        +apply(spec, handle)
        +inventory()
    }
    class PatchInstance {
        String instance_id
        String handle
    }
    class PatchSpec {
        String patch_id
        String fingerprint
        String package_id
        String version
        String variant
        HandlerId worker
        Vec~u8~ artifact
    }
    class PatchInstanceReport {
        u64 checked_at_unix
    }
    class Observation {
        PatchInstanceStatus status
        Option~String~ worker_internal_id
        Option~String~ error
        Map extended_info
    }
    VpPolicy ..> PatchManager : latest assignment
    PatchManager "1" *-- "0..*" PatchInstance : instances
    PatchManager "1" *-- "0..*" PatchHandler : handlers
    PatchHandler <|.. TetragonHandler
    PatchHandler <|.. EbpfHandler
    PatchInstance "1" *-- "1" PatchSpec : spec
    PatchInstance "1" *-- "0..1" PatchInstanceReport : report
    PatchInstanceReport *-- Observation
```

### Identity · CVE-2024-0582

| Field | Assigned by | Example |
| --- | --- | --- |
| `package_id` | Manifest | `CVE-2024-0582` |
| `patch_id` | Package loader | `CVE-2024-0582-deny-pbuf-ring` |
| `instance_id` | Agent when tracking starts | `3a46979c-5f8b-47cf-bb72-5562e623eb56` |
| Internal fingerprint | Package loader | `0dd28708e11bbad216aa033843486deb03406e233644bcc9f75eb0448748b880` |
| `handle` | Tetragon handler | `gc-vp-cve-2024-0582-0dd28708e11bbad216aa033843486deb` |
| `worker_internal_id` | Tetragon inventory | `"42"` → `"57"` after recreation, for example |

```text
fingerprint = hex(SHA256(lp("vp-instance-v1") || lp(package_id) || lp(version) ||
                     lp(variant) || lp(worker) || lp(SHA256(artifact))))
lp(x)   = u32_be(byte_length(x)) || x
handle  = "gc-vp-" + lowercase(package_id) + "-" + fingerprint[0..32]
```

A handle match prevents a duplicate add. It cannot prove ownership or verify loaded rule content.

## 3. Assignment and application

CJR calls VP Control directly in process. The [gRPC service](../agents/detection/rust/vp.proto)
calls the same function. The latest accepted policy from either source wins.
If the gRPC listener fails to start, the worker logs a warning and continues
to accept CJR updates. See the [local gRPC example](README.md#apply-a-policy-over-grpc).

```json
{"execute":"vp-set-policy","arguments":{"policy":{"packages":["CVE-2024-0582"]}}}
```

```mermaid
sequenceDiagram
    participant A as Aggregator
    participant C as CJR + command.rs
    participant V as VP Control
    participant M as PatchManager
    participant P as Local package
    participant H as TetragonHandler
    participant T as Tetragon via client
    A->>C: vp-set-policy
    C->>V: apply_policy(VpPolicy)
    V-->>C: Accepted
    C-->>A: Acknowledge receipt
    M->>V: Read latest assignment via watch channel
    loop Each distinct requested CVE
        M->>P: Read manifest.yaml and selected artifact
        P-->>M: PatchSpec or package error
        opt Valid new fingerprint
            M->>H: resolve_handle(spec)
            H-->>M: Policy name
            M->>M: Register instance with status = None
        end
    end
    M->>M: Refresh inventory before applying
    loop Requested instances confirmed missing
        M->>H: apply(spec, handle)
        H->>H: Replace metadata.name in memory
        H->>T: AddTracingPolicy(yaml, grpc)
        T-->>H: Empty response or RPC error
    end
    opt Any add attempted
        M->>M: Refresh inventory to capture worker IDs
    end
```

| Input | Behavior |
| --- | --- |
| Trusted, manually unpacked `vp/v1alpha1` package | Select the first unconditional variant with a registered handler |
| Unsupported conditions, invalid path or missing files | Log the package error and continue |
| New assignment during processing | Skip remaining obsolete adds. An in-flight RPC may finish |
| Empty list | Clear the assignment. Withdraw all tracked packages and verify removal of owned policies |

## 4. Periodic inspection

```mermaid
flowchart TD
    Tick["10 s tick · skip missed ticks"] --> Query["One inventory call per handler with instances"]
    Query --> List["ListTracingPolicies"]
    List -->|RPC failure| Unknown["unknown · retain last ID"]
    List -->|success| Filter["Domain grpc · empty namespace · gc-vp- prefix"]
    Filter --> Match{"Matches per handle"}
    Match -->|zero| Missing["missing · clear ID"]
    Match -->|multiple| Unknown
    Match -->|one| Translate["Map native state · record worker ID"]
    Unknown --> Save["Update instance.report and checked_at_unix"]
    Missing --> Save
    Translate --> Save
    Save -->|observation changed| Log["INFO · JSON report"]
    List -.-> Debug["DEBUG · raw client response"]
```

| Tetragon state | Common `status` |
| --- | --- |
| Enabled in enforce mode without an error | `enabled` |
| Enabled in monitor or monitor-only mode without an error | `monitoring` |
| Disabled | `disabled` |
| Partially enabled, or enabled with an error | `degraded` |
| Load error or runtime error | `error` |
| Loading or unloading | `pending` |
| Skipped | `skipped` |
| Unrecognized state or enabled with unknown mode and no error | `unknown` |
| Handle absent from a successful inventory | `missing` |
| Failed inventory or ambiguous handle | `unknown` |

### Report · example

`Inventory = HashMap<handle, Observation>` · The log prefixes each report with `patch_id`, `instance_id`, `worker` and `handle`. Each handler defines its own `extended_info` JSON object.

```json
{
  "checked_at_unix": 1797724800,
  "status": "enabled",
  "worker_internal_id": "42",
  "error": null,
  "extended_info": {
    "state": "TP_STATE_ENABLED",
    "state_code": 1,
    "mode": "TP_MODE_ENFORCE",
    "sensors": ["kprobe"],
    "kernel_memory_bytes": 4096,
    "domain": "grpc",
    "namespace": ""
  }
}
```

**Verification** · [Mock daemon test](../../agents/detection/rust/tests/vp.rs) covers application, polling, outage recovery, ID changes and disappearance. Live enforcement remains unverified.

**Future work** · [Reconciliation design](virtual-patching-package-management.md) covers persistence, repair, upgrades and removal. Today a missing policy requires resending the assignment.
