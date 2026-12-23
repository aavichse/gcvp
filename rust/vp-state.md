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
mode. [Native packages with modes](ebpf-handler.md#monitoring-and-enforcement)
default to monitoring. A policy update can promote one package to enforcement
or return it to monitoring. Packages without mode declarations keep their
original selection order.

---

## 2. How we track everything in memory

The central component is `PatchManager` in [patch.rs:130](src/patch.rs#L130).

```rust
pub struct PatchManager {
    handlers: HashMap<&'static str, Box<dyn PatchHandler>>,

    packages: BTreeMap<String, Result<String, String>>,

    instances: HashMap<String, PatchInstance>,
}
```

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

See [tetragon_handler.rs](src/tetragon_handler.rs#L39).

---

## 4. What an actual snapshot looks like

I ran the existing [Rust integration test](tests/vp.rs) with mock Tetragon and captured the JSON returned through the diagnostics socket.

These are actual serialized responses from the implementation, using test data. I shortened the package error list for readability.

### A. `dump policy` — What was requested?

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

This is the raw desired policy received through `vp-set-policy`.

It includes duplicates and invalid package IDs because validation happens during package processing.

### B. `dump packages` — What did we resolve?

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
- The `instance_id` identifies the selected revision in `dump patches`.
- Unassigned packages sitting on disk are excluded.
- Runtime status is absent from this view.

### C. `dump patches` — What instances are we tracking?

```json
{
  "patches": [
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

There is currently no `dump instances` command. The `dump patches` command serializes the `PatchInstance` collection.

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
Receive vp-set-policy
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

See [PatchManager::process](src/patch.rs#L202).

### Flow B — Periodic monitoring

Your current working tree has a polling interval of **10 seconds**, configured in [poc.rs:16](src/poc.rs#L16).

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

See [PatchManager::refresh_status](src/patch.rs#L164).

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

From the installed `sbin` directory, as the agent user:

```bash
sock="${WORK:-..}/storage/vp.sock"
```

```bash
echo 'dump policy' | nc -U "$sock" | jq
```

```bash
echo 'dump packages' | nc -U "$sock" | jq
```

```bash
echo 'dump patches' | nc -U "$sock" | jq
```

To get a compact instance inventory:

```bash
echo 'dump patches' | nc -U "$sock" | jq '
  .patches[] | {
    package_id,
    version,
    variant,
    worker,
    patch_id,
    instance_id,
    worker_id: .report.worker_internal_id,
    status: .report.status,
    mode: (.mode // .report.extended_info.mode),
    error: .report.error,
    last_checked: (.report.checked_at_unix | todateiso8601?)
  }'
```

These queries return the cached state. They do not trigger a fresh worker inspection. The three commands also run independently, so they do not guarantee a single atomic snapshot.

The socket implementation is in [ipc.rs](src/ipc.rs).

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

## 9. What I would recommend for a clearer snapshot

I would introduce a unified `dump snapshot` command with explicit separation between desired packages, resolved patches and observed instances.

For example, the following is a **proposed format**, using abbreviated IDs for readability.

```json
{
  "snapshot_at_unix": 1797931822,
  "summary": {
    "assigned_packages": 2,
    "resolved_packages": 1,
    "failed_packages": 1,
    "tracked_instances": 2,
    "enabled_instances": 2,
    "superseded_instances": 1
  },
  "packages": [
    {
      "package_id": "CVE-2024-0582",
      "assigned": true,
      "resolution": "resolved",
      "selected_patch_id": "patch-B",
      "error": null
    },
    {
      "package_id": "CVE-2024-2222",
      "assigned": true,
      "resolution": "failed",
      "selected_patch_id": null,
      "error": "Invalid manifest"
    }
  ],
  "patches": [
    {
      "patch_id": "patch-A",
      "package_id": "CVE-2024-0582",
      "version": "1.0.0",
      "variant": "demo",
      "worker": "tetragon"
    },
    {
      "patch_id": "patch-B",
      "package_id": "CVE-2024-0582",
      "version": "2.0.0",
      "variant": "demo",
      "worker": "tetragon"
    }
  ],
  "instances": [
    {
      "instance_id": "instance-A",
      "patch_id": "patch-A",
      "desired": false,
      "lifecycle": "superseded",
      "handle": "gc-vp-cve-2024-0582-old",
      "worker_internal_id": "42",
      "status": "enabled",
      "checked_at_unix": 1797931822,
      "error": null
    },
    {
      "instance_id": "instance-B",
      "patch_id": "patch-B",
      "desired": true,
      "lifecycle": "current",
      "handle": "gc-vp-cve-2024-0582-new",
      "worker_internal_id": "57",
      "status": "enabled",
      "checked_at_unix": 1797931822,
      "error": null
    }
  ]
}
```

This would allow us to answer three independent questions:

1. **Package** — What did management assign to this agent?
2. **Patch** — Which implementation did the agent select?
3. **Instance** — What is actually running on the host, and should it still be running?

The most important improvement would be separating **desired state, lifecycle state and observed runtime state**. An instance can be enabled and healthy from Tetragon's perspective while being obsolete from the agent's perspective.

The current implementation cannot express that distinction directly in an instance report.

---

## Relevant source files

| File | Responsibility |
|---|---|
| [command.rs](src/command.rs) | Receiving and storing desired policy |
| [package.rs](src/package.rs) | Loading packages, selecting variants and calculating identity |
| [patch.rs](src/patch.rs) | Managing instances, applying patches and updating observations |
| [tetragon_handler.rs](src/tetragon_handler.rs) | Mapping instances to Tetragon and translating statuses |
| [poc.rs](src/poc.rs) | Background processing and periodic monitoring |
| [ipc.rs](src/ipc.rs) | Exposing diagnostic snapshots |
| [tests/vp.rs](tests/vp.rs) | Integration tests covering the instance lifecycle |

**Verification note:** I captured the diagnostic output using the current working-tree implementation. The integration test subsequently timed out because its five-second wait is shorter than your locally modified ten-second polling interval. I verified that the complete test passes using the committed one-second interval in a temporary copy. I left your source files unchanged.
