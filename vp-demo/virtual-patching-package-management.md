# VP package management and reconciliation

**Design proposal for the Linux detection agent** · [Virtual patching POC](virtual-patching-poc.md)

When revision 43 arrives, a patch installed under revision 42 may still be protecting the host. **Accepting a policy changes the desired state. Only worker inspection establishes what is active.** A failed upgrade must leave a healthy previous patch in place and report both the requested and observed versions.

The agent already persists policy snapshots in [SQLite](../../agents/detection/rust/src/database.rs) and serves `vp-set-policy` and `vp-get-policy` through [Rust](../../agents/detection/rust/src/command.rs). This document proposes two additional tables, a versioned local repository and a reconciler. The examples describe expected behavior after implementation.

## 1. Who owns each decision?

| Question | Authority | Durable record in `storage/vp/vp.db` |
|---|---|---|
| Which packages should this host run? | Latest accepted full policy | `current_policy` and `policy_snapshots` |
| Which archives have been verified and unpacked? | Repository inspection of local files | `patch_packages` |
| Which patches are enforcing now? | Live inspection of owned worker resources | `patch_instances` records intent and last observation |

```mermaid
flowchart TD
    A[Aggregator] -->|vp-set-policy| C[CJR and Rust policy manager]
    C -->|Commit snapshot| P[(current_policy and policy_snapshots)]
    C -->|Wake after commit| R[Reconciler]
    P -->|Restore on startup| C
    C -->|Current snapshot| R
    R --> D[Package repository]
    D -->|Fetch assigned digest| H[Aggregator package endpoint]
    D --> F[Verified package directories]
    D --> K[(patch_packages)]
    R --> M[Patch manager]
    M --> I[(patch_instances)]
    M <-->|Apply, inspect, remove| W[Tetragon or native worker]
    W -->|Observed health| R
```

The CJR reply acknowledges durable acceptance. Downloads, probes and worker calls run asynchronously. `vp-get-policy` returns the desired snapshot. The proposed `vp-get-status` reports progress, observed versions, worker identity, last check time and failure reasons. A healthy old version can coexist with a failed replacement.

## 2. Identity and storage

A **policy revision** identifies a complete assignment. A **package ID** identifies a CVE across revisions. A **digest** identifies the archive bytes. A **patch instance** identifies one installation of a selected variant against a specific target. A revision change alone never requires reinstalling a healthy instance.

```mermaid
erDiagram
    CURRENT_POLICY {
        int id PK
        int revision
    }
    POLICY_SNAPSHOTS {
        int policy_revision PK
        string package_id PK
        string version
        string sha256
        int size
        int position
    }
    PATCH_PACKAGES {
        string package_id PK
        string sha256 PK
        string version
        int size
        string state
        string last_error
        int updated_at
    }
    PATCH_INSTANCES {
        string instance_id PK
        string package_id FK
        string sha256 FK
        int policy_revision
        string variant
        string worker
        string worker_handle
        string target_identity
        string state
        string last_error
        int updated_at
    }
    CURRENT_POLICY |o..o{ POLICY_SNAPSHOTS : selects
    PATCH_PACKAGES |o..o{ POLICY_SNAPSHOTS : matches
    PATCH_PACKAGES ||--o{ PATCH_INSTANCES : supports
```

The dotted links are logical lookups. An assignment can exist before its package arrives, and old assignments survive local cleanup. Only the instance-to-package link is an enforced foreign key.

### Existing policy tables

- `current_policy` has one row with `id = 1`. A null revision means no policy has been accepted. A non-null revision with zero matching rows means an explicit withdrawal of all packages.
- `policy_snapshots` stores one row per `(policy_revision, package_id)`. Its primary key supports revision lookups, its package ID index supports history queries, and `position` preserves CJR ordering. Superseded empty snapshots have no rows.
- Continue accepting identical replays and rejecting stale or conflicting revisions. Keep the existing CJR schema. Derive each row's `policy_revision` from its parent.

### Proposed SQLite additions

Apply the following migration before starting reconciliation. Enable foreign keys on every connection before beginning a transaction. Preserve all existing policy rows.

```sql
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE IF NOT EXISTS patch_packages (
    package_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    version TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size > 0),
    state TEXT NOT NULL CHECK (state IN
        ('pending','downloading','verifying','ready','failed','removing')),
    last_error TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (package_id, sha256)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_patch_packages_state
    ON patch_packages(state);

CREATE TABLE IF NOT EXISTS patch_instances (
    instance_id TEXT PRIMARY KEY NOT NULL,
    package_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    policy_revision INTEGER NOT NULL,
    variant TEXT NOT NULL,
    worker TEXT NOT NULL,
    worker_handle TEXT,
    target_identity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('applying','active','removing','removed','failed','unknown')),
    last_error TEXT,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (package_id, sha256)
        REFERENCES patch_packages(package_id, sha256)
);

CREATE INDEX IF NOT EXISTS idx_patch_instances_package_id
    ON patch_instances(package_id, sha256);
CREATE INDEX IF NOT EXISTS idx_patch_instances_state
    ON patch_instances(state);

COMMIT;
```

| Field | Meaning |
|---|---|
| `sha256`, `version`, `size` | Lowercase archive digest, manifest version and compressed byte count. Normalize digest case for lookups. Reject inconsistent metadata for identical bytes. |
| `instance_id` | Stable agent-owned identity derived from package ID, digest, worker, variant, target and effective rule content. Persist it before calling the worker. |
| `policy_revision` on an instance | Assignment that initiated installation. Preserve it while reusing the instance across revisions. |
| `variant`, `worker`, `target_identity` | Selected manifest variant, adapter name and resolved build or kernel identity used to check applicability. |
| `worker_handle` | Worker-specific reference returned or discovered after application. May be absent during recovery. |
| `last_error`, `updated_at` | Most recent failure reason and UTC Unix seconds of the last state update or inspection. Clear errors after recovery. |

### Inspect one host

This query includes withdrawn instances. Filtering only by the current revision would hide precisely the old patches that still need cleanup. Multiple rows for one CVE are expected during replacement.

```sql
WITH desired AS (
    SELECT s.* FROM policy_snapshots AS s
    JOIN current_policy AS c ON c.revision = s.policy_revision
), ids AS (
    SELECT package_id FROM desired
    UNION SELECT package_id FROM patch_instances WHERE state <> 'removed'
)
SELECT ids.package_id, d.version AS desired_version,
       candidate.state AS download_state, installed.version AS instance_version,
       i.state AS last_observed, i.policy_revision AS installed_under,
       i.worker_handle, i.last_error
FROM ids
LEFT JOIN desired AS d USING (package_id)
LEFT JOIN patch_packages AS candidate
    ON candidate.package_id = ids.package_id AND candidate.sha256 = lower(d.sha256)
LEFT JOIN patch_instances AS i
    ON i.package_id = ids.package_id AND i.state <> 'removed'
LEFT JOIN patch_packages AS installed
    ON installed.package_id = i.package_id AND installed.sha256 = i.sha256
ORDER BY ids.package_id, i.instance_id;
```

## 3. Local repository and package state machine

Use a digest directory under each CVE so an upgrade cannot overwrite files needed by the running patch. The package root inside each digest directory follows the [Tetragon](virtual-patching-examples/CVE-2021-4034/manifest.yaml) and [native eBPF](virtual-patching-examples/CVE-2021-26708/manifest.yaml) examples.

```text
storage/vp/
├── vp.db
├── .staging/
└── CVE-2021-4034/
    ├── <old-sha256>/
    │   ├── manifest.yaml
    │   ├── artifacts/pkexec.yaml
    │   └── probes/inspect-polkit
    └── <new-sha256>/
        ├── manifest.yaml
        ├── artifacts/pkexec.yaml
        └── probes/inspect-polkit
```

```mermaid
stateDiagram-v2
    [*] --> pending : assigned and absent
    pending --> downloading : start fetch
    downloading --> verifying : archive received
    downloading --> failed : fetch failed
    verifying --> failed : verification failed
    verifying --> ready : publish directory
    failed --> pending : retry due
    ready --> pending : missing or invalid files
    ready --> removing : unreferenced
    failed --> removing : withdrawn
    pending --> removing : withdrawn
    removing --> [*] : cleanup confirmed
```

| Transition | Required action |
|---|---|
| Absent to pending | Insert one inventory row per package ID and digest. Coalesce repeated requests for the same bytes. |
| Downloading to verifying | Fetch the assigned archive through the aggregator into private staging. Enforce the assigned byte count and SHA-256 before extraction. |
| Verifying to ready | Bound expansion, reject unsafe paths, links and special files, and verify manifest ID, version and referenced files. Rename the complete directory atomically on the same filesystem, then mark it ready. |
| Failure or interruption | Record the error, discard incomplete staging and retry transient failures with capped backoff. Quarantine invalid content. Never execute unverified probes. |
| Removing to absent | Recheck references, delete the directory, then delete the inventory row. Retry interrupted deletion idempotently. |

After a crash between rename and database commit, revalidate the files against trusted verification evidence or fetch the assigned archive again. A directory name alone cannot prove archive integrity. Missing files do not establish that the worker stopped enforcing.

## 4. Patch instance state machine

A ready package can have zero, one or several instances. During a safe upgrade the old and new handles must both remain visible until cleanup finishes.

```mermaid
stateDiagram-v2
    [*] --> applying : persist intent
    applying --> active : inspect healthy
    applying --> failed : confirmed rejection
    applying --> unknown : uncertain result
    active --> unknown : restart or lost contact
    active --> removing : withdrawal or safe retirement
    removing --> removed : absence confirmed
    removing --> failed : removal rejected
    removing --> unknown : timeout
    failed --> unknown : inspect before retry
    unknown --> active : owned and healthy
    unknown --> removed : confirmed absent
    unknown --> removing : owned and obsolete
    unknown --> failed : confirmed unhealthy
    removed --> applying : desired again
    removed --> [*] : retention complete
```

| Observation | Reconciler response |
|---|---|
| Apply requested | Commit `applying` and the intended identity before the worker call. Record the returned handle and inspect it. |
| Healthy | Record `active` only after checking ownership, target, effective content and worker health. For Tetragon check enabled enforcement and hook health where available. For native eBPF check the owned link and program against the target. |
| Definite failure | Record `failed` and the operation that failed in `last_error`. Inspect before retrying. A failed removal may still be enforcing. |
| Timeout, crash or worker outage | Treat the observation as `unknown`. Rediscover by stable identity and inspect before retrying. Never adopt or delete a resource on a name match alone. |
| Removal requested | Journal `removing`, remove only owned resources and confirm absence before recording `removed`. If the desired attachment disappeared unexpectedly, schedule repair. |

## 5. Reconciliation algorithm

Wake the reconciler on startup, committed policy changes, completed downloads, relevant target or worker events, and a periodic timer. Coalesce events and serialize operations per package ID. Use short database transactions and release the policy lock before network, probe or worker calls.

**Work set** = current desired IDs ∪ IDs with outstanding instances ∪ IDs in local inventory. This captures withdrawals, partial upgrades and abandoned downloads even when the current policy contains zero packages.

```mermaid
flowchart TD
    A[Read current snapshot] --> B{Policy received?}
    B -->|No| Z[Preserve state and wait]
    B -->|Yes| C[Collect desired, installed and cached IDs]
    C --> D[Inspect owned instances for one ID]
    D --> E{Still assigned?}
    E -->|No| F[Retire owned instances and clean up]
    E -->|Yes| G{Desired digest ready?}
    G -->|No| H[Fetch or retry while retaining healthy protection]
    G -->|Yes| I{Applicable?}
    I -->|Unresolved| J[Report and retry]
    I -->|No| F
    I -->|Yes| K{Matching healthy instance?}
    K -->|Yes| L[Keep it and retire obsolete handles]
    K -->|No| M{Safe to install or swap?}
    M -->|Yes| N[Apply, verify, then retire old handles]
    M -->|No| J
```

### Decision matrix

| Desired | Repository | Live observation | Next action |
|---|---|---|---|
| No accepted policy | Any | Any | Preserve resources. Await a policy. |
| Assigned | Absent or invalid | Any | Fetch or repair local files. Preserve healthy instances. |
| Assigned | Ready | Uncertain ownership or health | Inspect again before mutation. |
| Assigned | Ready | Definitively inapplicable | Retire owned patches and report `not-applicable`. Keep the assigned package. |
| Assigned | Ready | Applicable, no instance | Apply or repair. |
| Assigned | Ready | Correct healthy instance | Keep it. Retire any obsolete owned handles. |
| Assigned | Ready | Older digest, variant or target | Replace only through a safe worker transition. |
| Withdrawn | Any | Owned instance remains | Remove and confirm absence. |
| Withdrawn | Unreferenced | No surviving instance | Collect eligible files and records. |

```rust
// Illustrative control flow. Each call works on a single package ID.
let Some(snapshot) = policy::snapshot() else { return };
for id in union_of_desired_instance_and_inventory_ids(&snapshot) {
    serialize_by_id(id, || {
        let desired = latest_assignment(id);
        let observed = inspect_owned_instances(id);
        let local = repository.inspect(id);
        let action = decide(desired, local, observed);
        if assignment_changed_since_decision(id) {
            return requeue(id);
        }
        execute_one_step_and_record_result(id, action);
    });
}
```

### Replacement, rollback and cleanup

1. Recheck the current assignment and target build immediately before each side effect. If superseded, cancel obsolete work and requeue. Record any completed worker operation even when its initiating revision has been superseded.
2. If coexistence is safe, apply the candidate, verify health, then retire the previous instance. If coexistence is unsafe, require a worker-supported verified swap or tested rollback mechanism. Otherwise keep the healthy instance and report a replacement conflict.
3. If a candidate fails, inspect it and remove any partial owned installation when safe. Preserve the previous healthy instance. Report both handles while cleanup is outstanding. A newer policy can deliberately select an older digest through the same replacement path.
4. Retain confirmed withdrawal records through polling until a later accepted revision supersedes them. Retire obsolete instance records only after confirmed absence and the reporting window. Delete inventory only when no assignment, in-flight work or instance row references it. Historical policy rows alone do not pin files.

Derive `pending`, `applied`, `not-applicable`, `failed` and `removed` for reporting. Upgrade and repair are decisions, not additional stored states. A disconnected aggregator leaves the last accepted snapshot in force.

## 6. Example A — upgrade, withdrawal and new assignment

The following examples use illustrative releases, digest aliases and handles. The repository fixtures describe version 1.0.0 of the two existing packages. The additional releases and the sudo package are hypothetical.

| Package | Revision 42 | Revision 43 | Decision |
|---|---|---|---|
| CVE-2021-4034 | 1.0.0 / A | 2.0.0 / B | Upgrade using a worker that supports coexistence |
| CVE-2021-26708 | 1.0.0 / C | Absent | Withdraw the owned eBPF instance |
| CVE-2021-3156 | Absent | 1.0.0 / D | Fetch, evaluate and apply |

```mermaid
sequenceDiagram
    participant P as Policy manager
    participant R as Reconciler
    participant D as Repository
    participant W as Workers
    P->>R: Revision 43 committed
    R->>W: Inspect A and C from revision 42
    R->>D: Fetch and verify B
    D-->>R: B ready
    R->>W: Apply B alongside A
    W-->>R: B healthy on inspection
    R->>W: Retire A and confirm absence
    R->>W: Withdraw C and confirm absence
    R->>D: Fetch and verify D
    D-->>R: D ready
    R->>W: Apply D after applicability check
    W-->>R: D healthy on inspection
```

The sequence shows one possible order across CVEs. Independent withdrawals need not wait for unrelated downloads. Each cell below summarizes the rows in one table. Instance entries show digest, state and initiating revision.

| Moment | `current_policy` | `patch_packages` | `patch_instances` |
|---|---:|---|---|
| Before | 42 | A ready, C ready | A active (42), C active (42) |
| After acceptance | 43 | A ready, B downloading, C ready, D pending | A active (42), C active (42) |
| During replacement | 43 | A, B, C ready, D pending | A active (42), B active (43), C active (42) |
| After verification | 43 | A, B, C, D ready | A removed (42), B active (43), C removed (42), D active (43) |

The snapshot rows for revision 42 remain queryable. A and C become eligible for collection once their retained instance records expire. A later revision assigning the same B and D needs no reinstallation if live checks still pass.

## 7. Example B — failed upgrade and recovery

Start again at revision 42 with CVE-2021-4034 active on A. Revision 43 requests B. The archive verifies successfully, but the worker rejects activation. The reconciler distinguishes a ready artifact from a failed instance.

```mermaid
sequenceDiagram
    participant R as Reconciler
    participant DB as SQLite
    participant W as Worker
    R->>DB: Commit B ready and instance B applying
    R->>W: Apply B
    W-->>R: Activation rejected
    R->>W: Inspect A and B
    W-->>R: A healthy, B absent
    R->>DB: Record B failed and preserve A active
    Note over R,W: Retry after worker recovery
    R->>W: Recheck ownership and target
    W-->>R: A healthy, B absent
    R->>DB: Record B applying
    R->>W: Apply and inspect B
    W-->>R: B healthy
    R->>DB: Record B active and A removing
    R->>W: Remove A and inspect
    W-->>R: A absent
    R->>DB: Record A removed
```

| Moment | Current revision | Inventory | Instance A | Instance B |
|---|---:|---|---|---|
| Before | 42 | A ready | active | — |
| Candidate staged | 43 | A and B ready | active | applying |
| Activation failed | 43 | A and B ready | active | failed, activation rejected |
| Retry verified | 43 | A and B ready | removing | active |
| Cleanup confirmed | 43 | A and B ready | removed | active |

At failure, report desired version **2.0.0**, observed active version **1.0.0**, and outcome **failed**. Retry from verified B without downloading again. If inspection times out, report an unknown observation and resolve ownership before retrying.

## 8. Implementation and acceptance

| Phase | Deliverable | Acceptance check |
|---|---|---|
| 1 | Add the two tables and Rust repository operations beside the existing policy store. | Upgrade an existing database without changing the active revision. Store two digests of one CVE and reject deletion of referenced inventory. |
| 2 | Implement a decision function and simulated worker observations. | Cover the matrix, identical policy replay, an unchanged package across revisions, empty-policy withdrawal and an upgrade superseded mid-flight. |
| 3 | Integrate downloads, verification and recovery. | Reject a bad digest or unsafe archive, recover interrupted staging and retain healthy protection during an outage. |
| 4 | Connect worker adapters and report observed status. | Exercise both examples, blocked coexistence, lost attachments, foreign handle collisions and restart between worker success and database update. |

For each failure test, inspect the current assignment, inventory rows, instance rows and independent worker evidence. Success requires no duplicate installation, no deletion of unrelated resources and no claim of healthy enforcement without verification.
