# Virtual patch state

## 1. The conceptual model

| Entity | Meaning | Example |
|---|---|---|
| **Package** | A distributable definition of a virtual patch, containing a manifest and one or more variants. | `CVE-2024-0582` |
| **Patch (PatchSpec)** | The selected implementation of a package for a supported worker. | Version `1.0.0`, variant `demo`, worker `tetragon` |
| **Instance (PatchInstance)** | A concrete patch tracked on this host, including its runtime identity and observed status. | Tetragon policy `42`, enabled |
| **Report (PatchInstanceReport)** | The latest observation of that instance from the worker. | Enabled, enforce mode, last checked timestamp |

The relationship looks like this:

```text
                  VP Policy
                      │
                      │ assigns
                      ▼
            Package CVE-2024-0582
            Version 1.0.0
                      │
             ┌────────┴────────┐
             │                 │
        Variant A         Variant B
        Worker: eBPF      Worker: Tetragon
        Unsupported       Supported ✓
                               │
                               ▼
                           PatchSpec
                         ID: CVE-2024-0582-demo
                               │
                               ▼
                         PatchInstance
                         UUID: 3a46979c-...
                         Handle: gc-vp-...
                               │
                               ▼
                       Tetragon Worker
                       Internal ID: 42
                               │
                               ▼
                         Status Report
                         Status: enabled
                         Mode: enforce
```

The manager selects the **first supported variant** within the requested
mode. Tetragon and [native packages with modes](ebpf-handler.md#monitoring-and-enforcement)
default to monitoring. A policy update can promote one package to enforcement
or return it to monitoring. Packages without mode declarations keep their
original selection order.

---

## 2. How we track everything in memory

The [patch manager](src/patch.rs) owns the following collections.

```rust
pub struct PatchManager {
    handlers: Handlers,
    health: BTreeMap<&'static str, HandlerHealth>,

    packages: BTreeMap<String, Result<String, String>>,

    instances: HashMap<String, PatchInstance>,
}
```

### Handler registration and health

Each `HandlerId` has a fixed slot. The VP worker awaits eBPF initialization
when compiled in, then connects to Tetragon and calls `GetVersion`. A successful
registration installs the handler and its incident subscription together.
If initialization fails, an empty slot stays empty and reports `init_failed`.
A failed replacement preserves the previous handler and subscription.

`ListHandlers` reads the cached results. Inventory supplies the check result
and timestamp for handlers with tracked instances. Every 10 seconds the worker
also checks idle handlers. An error sets `unhealthy` until a successful check
sets `healthy`. A healthy handler can still report a disabled or missing patch.

### Packages collection

Tracks the result of resolving each assigned package.

| Package ID | Resolution result |
|---|---|
| CVE-2024-0582 | `Ok("a106f990...")` |
| CVE-2024-2222 | `Err("invalid or unsupported manifest")` |
| CVE-2024-4444 | `Err("missing or unsafe package directory")` |

The package and instance maps use the same internal revision fingerprint for lookup.

### Instances collection

Tracks the actual patch specifications and their runtime observations.

| Instance ID | Package | Version | Worker | Worker ID | Status |
|---|---|---|---|---|---|
| `3a46979c-...` | CVE-2024-0582 | 1.0.0 | tetragon | 42 | enabled |

Each instance contains the following structure:

```text
PatchInstance
├── instance_id
├── spec: Box<PatchSpec>
│   ├── patch_id
│   ├── fingerprint (internal)
│   ├── package_id
│   ├── version
│   ├── variant
│   ├── worker
│   └── artifact (raw bytes)
│
├── handle
│
└── report: PatchInstanceReport
    ├── checked_at_unix
    └── observation
        ├── status
        ├── worker_internal_id
        ├── error
        └── extended_info
```

The `PatchSpec` is embedded inside `PatchInstance`. This is why we don't have a separate patches collection.

---

## 3. How an instance is identified

| Identifier | Assigned by | Purpose |
|---|---|---|
| `package_id` | Manifest | Assigned CVE |
| `patch_id` | Package loader | Package ID followed by a hyphen and the selected variant name |
| `instance_id` | Detection agent | UUID allocated when tracking starts |
| `handle` | Worker handler | Name used to locate the patch in the worker |
| `worker_internal_id` | Tetragon | Runtime identifier assigned by the worker |

### Internal revision fingerprint

Generated in [package.rs](src/package.rs#L80) using SHA-256 over the following length-prefixed fields:

```text
vp-instance-v1
package_id
version
variant_name
worker
SHA256(artifact_bytes)
```

Mode-aware packages also hash the mode. Native packages with configuration
hash the serialized deployment options. Each mode has separate counters.
An unchanged revision reuses its tracked UUID. Changing the version, worker
or artifact can create a new instance with the same patch ID. Restarting
the agent or dropping and reassigning the package starts a new tracking
lifetime with a fresh UUID. The fingerprint keeps the worker handle stable.

### Worker handle

For Tetragon, the handler generates a deterministic policy name.

```text
gc-vp-<lowercase-package-id>-<first-32-characters-of-fingerprint>
```

For example:

```text
gc-vp-cve-2024-0582-a106f990a941776ae913124d4a323d52
```

This is how we rediscover an existing policy in Tetragon.

### Worker internal ID

Tetragon might initially assign ID `42`. After recreating the policy, it might assign ID `57`.

The detection agent still tracks the same instance through its handle, updates the internal ID and logs a warning that ownership is unverified.

See [TetragonHandler::resolve_handle](src/tetragon/mod.rs#L164).

---

## 4. Reading agent state

The examples below illustrate the data in the TUI with abbreviated test
fixtures. See the [protobuf schema](vp.proto) for the wire format. In
particular, the TUI decodes worker-specific JSON in `extended_info`.

### A. `GetPolicy` — What was requested?

```json
{
  "policy": {
    "packages": [
      "../escape",
      "CVE-2024-3333",
      "CVE-2024-2222",
      "CVE-2024-4444",
      "CVE-2024-0582",
      "CVE-2024-0582"
    ]
  }
}
```

This is the raw desired policy most recently accepted through CJR `vp-set-policy` or gRPC `ApplyPolicy`.

It includes duplicates and invalid package IDs because validation happens during package processing.

### B. `ListPackages` — What did we resolve?

```json
{
  "packages": [
    {
      "package_id": "CVE-2024-0582",
      "patch_id": "CVE-2024-0582-demo",
      "instance_id": "3a46979c-5f8b-47cf-bb72-5562e623eb56",
      "version": "1.0.0",
      "variant": "demo",
      "worker": "tetragon"
    },
    {
      "package_id": "CVE-2024-2222",
      "error": "invalid or unsupported manifest: missing field `apiVersion`"
    },
    {
      "package_id": "CVE-2024-4444",
      "error": "missing or unsafe package directory /tmp/.tmpEgIOFz/vp/CVE-2024-4444"
    }
  ]
}
```

Important observations:

- Duplicate assignments are consolidated.
- Failed packages are visible.
- Successful packages contain their selected patch specification.
- The `instance_id` identifies the selected revision in `ListInstances`.
- Unassigned packages sitting on disk are excluded.
- Runtime status is absent from this view.

### C. `ListInstances` — What instances are we tracking?

```json
{
  "instances": [
    {
      "patch_id": "CVE-2024-0582-demo",
      "instance_id": "3a46979c-5f8b-47cf-bb72-5562e623eb56",
      "package_id": "CVE-2024-0582",
      "version": "1.0.0",
      "variant": "demo",
      "worker": "tetragon",
      "handle": "gc-vp-cve-2024-0582-a106f990a941776ae913124d4a323d52",
      "report": {
        "checked_at_unix": 1797931822,
        "status": "enabled",
        "worker_internal_id": "42",
        "error": null,
        "extended_info": {
          "domain": "grpc",
          "namespace": "",
          "state": "TP_STATE_ENABLED",
          "state_code": 1,
          "mode": "TP_MODE_ENFORCE",
          "sensors": [
            "kprobe"
          ],
          "kernel_memory_bytes": 0
        }
      }
    }
  ]
}
```

**This is effectively our instances snapshot.**

`ListPatches` returns the selected patches. `ListInstances` includes other tracked revisions as well.

The artifact bytes are intentionally excluded from both dumps.

### Summary of the captured test scenario

| Metric | Count |
|---|---:|
| Requested package entries | 6 |
| Unique requested packages | 5 |
| Successfully resolved packages | 1 |
| Failed packages | 4 |
| Tracked instances | 1 |
| Enabled instances | 1 |

---

## 5. How instances are monitored

There are two separate flows in the implementation.

### Flow A — Policy processing

Triggered when a policy is received.

```text
Receive vp-set-policy or ApplyPolicy
         │
         ▼
Deduplicate package IDs
         │
         ▼
Load manifest and artifact
         │
         ▼
Select supported variant
         │
         ▼
Calculate revision fingerprint
         │
         ▼
Create or reuse tracked instance
         │
         ▼
Query worker inventory
         │
         ├── Present ──────► Update report
         │
         ├── Unknown ──────► Update report
         │
         └── Missing
                │
                ▼
           Apply patch
                │
                ▼
        Query inventory again
                │
                ▼
           Update report
```

See [PatchManager::process](src/patch.rs#L690).

### Flow B — Periodic monitoring

The [VP worker](src/vp.rs#L17) polls every **10 seconds**. For tracked Tetragon instances the flow is

```text
Every 10 seconds
       │
       ▼
ListTracingPolicies()
       │
       ▼
Build inventory indexed by handle
       │
       ▼
For every tracked instance
       │
       ├── Find matching handle
       ├── Translate worker status
       ├── Update worker internal ID
       ├── Update check timestamp
       └── Log observation changes
```

The agent makes one inventory request per relevant worker and matches all tracked instances against that inventory.

Tetragon inventory is read-only. An externally deleted Tetragon policy
is reported as `missing` until reassignment. The native eBPF worker can
repair links for the selected revision and the last verified fallback.

See [PatchManager::refresh_status](src/patch.rs#L402).

---

## 6. What statuses can be reported?

Each worker handler translates native state to `PatchInstanceStatus`. The manager records it in `report.status` and keeps native diagnostics in `report.extended_info`.

| Reported status | Meaning |
|---|---|
| `enabled` | Worker reports enforcement enabled without an error. |
| `monitoring` | Worker reports monitoring without enforcement. |
| `pending` | Worker is loading or unloading the patch. |
| `skipped` | Worker skipped the patch. |
| `disabled` | Policy exists but is disabled. |
| `degraded` | Policy is partially enabled, or enabled with an error. |
| `error` | Worker reports a loading or runtime error. |
| `missing` | Worker inventory succeeded, but the expected handle was absent. |
| `unknown` | The agent could not reliably determine the worker state. |

An instance can also have `report: null` before its first observation. The TUI displays this as `pending`.

### Example lifecycle of a single instance

The following illustrates how the same instance can evolve over time.

| Time | Event | Status | Worker ID |
|---|---|---|---|
| 10:00:00 | Instance created | No report | — |
| 10:00:01 | Initial inventory | `missing` | — |
| 10:00:02 | Patch applied successfully | `enabled` | 42 |
| 10:00:10 | Normal polling | `enabled` | 42 |
| 10:00:20 | Tetragon unavailable | `unknown` | 42 |
| 10:00:30 | Worker recovered with recreated policy | `disabled` | 57 |
| 10:00:40 | Worker reports hook failure | `error` | 57 |
| 10:00:50 | Policy deleted externally | `missing` | — |

The instance ID and handle remain unchanged throughout this example.

Two important behaviors:

- `unknown` preserves the last known worker ID when no new ID is available.
- `missing` clears the worker ID because a successful inventory confirmed the policy is absent.

---

## 7. What is actually reported, and where?

The current Rust POC provides local observability.

| Information | In memory | Diagnostics socket | Logs |
|---|:---:|:---:|:---:|
| Desired policy | ✓ | ✓ | ✓ |
| Package resolution | ✓ | ✓ | ✓ |
| Package loading errors | ✓ | ✓ | ✓ |
| Instance identity | ✓ | ✓ | ✓ |
| Worker handle | ✓ | ✓ | ✓ |
| Latest runtime status | ✓ | ✓ | On change |
| Last check timestamp | ✓ | ✓ | On change |
| Worker-specific information | ✓ | ✓ | On change |
| Raw artifact | ✓ | — | — |
| Historical observations | — | — | Changes only |

The timestamp is refreshed on every observation, while an info-level report is logged only when the observation changes.

**I did not find an upstream instance-status reporting mechanism to the aggregator or management in this Rust implementation.** The current reporting mechanisms are the local Unix socket and agent logs.

### How to inspect a running agent

Use [the gRPC examples](../../../docs/README.md#query-the-agent) to query
the running agent. Each request reads cached state independently and does
not trigger a new worker inspection.

---

## 8. Important lifecycle gaps in the current implementation

These are the behaviors I think are particularly important to understand before extending the mechanism.

| Scenario | Current behavior |
|---|---|
| Same policy received again | Existing instance is reused if its fingerprint is unchanged. |
| Updated package version | A new instance is created. The previous instance remains tracked while the package is assigned. |
| Artifact content changes | A new instance ID is generated on the next policy processing. |
| Package reload fails | The package shows an error, but its previous instances remain tracked. |
| Package removed from policy | Remove owned policies, then drop instances after inventory confirms absence. |
| Removal fails | Keep the instance and retry on the next poll. Unverified ownership requires manual cleanup. |
| Worker policy deleted externally | Instance becomes `missing`. No automatic periodic repair. |
| Agent process restarts | In-memory assignments and instance tracking are lost. Existing worker policies can be rediscovered after reassignment. |
| Unknown worker policy exists | It is not automatically adopted into the tracked instances collection. |
| Apply operation fails | The failure is logged. The subsequent inventory determines the reported status. |

### One package can have multiple tracked instances

This is especially significant.

Suppose we upgrade `CVE-2024-0582` from version `1.0.0` to `2.0.0`.

The internal state can become:

```text
packages
└── CVE-2024-0582 ──────────────► instance-B

instances
├── instance-A
│   ├── package: CVE-2024-0582
│   ├── version: 1.0.0
│   └── status: enabled
│
└── instance-B
    ├── package: CVE-2024-0582
    ├── version: 2.0.0
    └── status: enabled
```

Both instances can remain enabled and monitored.

There is currently no explicit `superseded`, `obsolete`, `pending_removal` or `desired` field on an instance.

This follows from the retention logic in [patch.rs](src/patch.rs#L240), which retains instances according to package assignment, regardless of whether their instance ID is still the selected one.

---

## 9. Selection and observed state

`GetPolicy` includes resolution for each assigned package. `ListPackages`
shows package errors and the selected instance. `ListPatches` returns
successful selections only. Each record in `ListInstances` has a `selection`
field independent of the observed worker status. The eBPF tab requests
`ListInstances` with the worker filter set to `ebpf`. `ListIncidents` includes
retained events even after a package is withdrawn.

## Relevant source files

| File | Responsibility |
|---|---|
| [command.rs](src/command.rs) and [gRPC](src/grpc/service.rs) | Translate CJR and gRPC requests into a policy |
| [policy.rs](src/policy.rs) | Store and publish the latest desired policy |
| [package.rs](src/package.rs) | Loading packages, selecting variants and calculating identity |
| [patch.rs](src/patch.rs) | Managing instances, applying patches and updating observations |
| [tetragon/mod.rs](src/tetragon/mod.rs) | Mapping instances to Tetragon and translating statuses |
| [vp.rs](src/vp.rs) | Background processing and periodic monitoring |
| [grpc/query.rs](src/grpc/query.rs) | Handling typed diagnostic queries |
| [tests/vp.rs](tests/vp.rs) | Integration tests covering the instance lifecycle |
