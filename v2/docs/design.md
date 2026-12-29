# Virtual Patching POC - Tetragon integration

**Status:** draft · v2, a clean redesign, not compatible with `vp/v1alpha1`

## 1. Virtual Patching Chain

A **policy** assigns **packages** to a host. A package is one CVE and contains **patches**. A patch is one complete mitigation and contains **variants**. Exactly one variant runs per patch, as one **instance**: a single artifact loaded by its **worker**.

| Level | What it is | How many | Chosen by |
|---|---|---|---|
| **Policy** | The desired state of a host: which packages, which patches, which mode | One per host | Operator |
| **Package** | One CVE: an ID, a version and its patches | Any number per policy | Policy |
| **Patch** | One complete mitigation of the CVE | One or more per package | Policy |
| **Variant** | One implementation of a patch for a class of hosts | Exactly one per patch | Agent, unless the policy names one |
| **Instance** | One artifact loaded by its worker | One per patch | Follows from variant and mode |

```text
Policy  revision 45
└── Package  CVE-2024-2961
    └── Patch  block-gconv-module      mode enforce, from the policy
        └── Variant  override          selected by the agent
            └── Instance               artifacts/override-gconv.yaml, loaded by the Tetragon worker
```

In this document **policy** always means the operator's file. The artifact of the Tetragon worker is a Tetragon file, always called a **tracing policy** (chapter 5).

### 1.1 Policy

What the operator wants a host to run.

```json
{
  "revision": 45,
  "packages": {
    "CVE-2024-0582": {
      "block-pbuf-ring": { "mode": "enforce" },
      "block-io-uring": { "mode": "monitor" }
    },
    "CVE-2024-2961": {
      "block-gconv-module": { "mode": "enforce", "variant": "kill" }
    }
  }
}
```

- **Complete.** A policy is the whole desired state. Each accepted policy replaces the previous one, and anything no longer listed is removed.
- **Revision.** Recorded and reported. It is not compared: the last policy accepted is the current one.
- **Patches are named.** Each package lists at least one patch. The agent never picks a patch.
- **Mode per patch.** Each patch entry has a `mode`: `monitor` or `enforce`.
- **Variant is optional.** Without `variant`, the agent selects it. With `variant`, the policy names it.

### 1.2 Package

One CVE. The unit that is distributed and versioned.

```text
CVE-2024-2961/
├── manifest.yaml
└── artifacts/
    ├── observe-gconv.yaml
    ├── override-gconv.yaml
    └── deny-gconv.yaml
```

```yaml
apiVersion: vp/v2
kind: Package
id: CVE-2024-2961
version: 2.0.0
summary: glibc iconv ISO-2022-CN-EXT overflow
patches:
  - name: block-gconv-module
    summary: Fail calls into the ISO-2022-CN-EXT conversion module
    impact: Conversions to ISO-2022-CN-EXT stop working
    artifacts:
      monitor: artifacts/observe-gconv.yaml      # default for every variant
    variants:
      - name: override
        worker: tetragon
        when: {tetragon.uprobe_regs_change: true}
        artifacts:
          enforce: artifacts/override-gconv.yaml
      - name: kill
        worker: tetragon
        artifacts:
          enforce: artifacts/deny-gconv.yaml
```

- **Names are unique:** patches within a package, variants within a patch. A name uses lowercase letters, digits and hyphens.
- **Valid:** every variant names an existing file for each mode, and no file path leaves the package directory.
- **Order is the author's preference,** for patches and for variants.
- **Mitigated:** a package is mitigated when at least one of its selected patches is enforcing.
- **At run time** a package holds its patches and one assignment for each patch the policy selected (chapter 2).

### 1.3 Patch

One complete mitigation of the CVE.

- **Complete.** It mitigates the CVE alone and needs no other patch.
- **Independent.** No ordering and no dependencies between patches. A failure affects only that patch.
- **One artifact.** Everything the mitigation needs is in the single artifact it loads, and it is loaded as a whole.
- **Several per CVE.** The policy may select more than one, each with its own mode.
- **Default monitor.** `artifacts.monitor` on the patch is the monitor file of every variant, so it is written once.
- **ID.** `<package>/<patch>`, for example `CVE-2024-2961/block-gconv-module`. It never changes with the version, variant or mode. Status and incidents are reported per patch ID.

### 1.4 Variant

One implementation of a patch for a class of hosts. All variants of a patch are the same mitigation.

- **`worker`:** which worker loads the variant (chapter 4). Required. `tetragon` today; `ebpf` is reserved, and other workers, such as one for the JVM, can follow.
- **`when`:** the facts that must hold, as a map of fact names to required values. Optional. A fact's name starts with the variant's own worker, as in `tetragon.uprobe_regs_change`, and that worker answers it.
- **`artifacts.enforce`:** the file loaded in enforce mode. Required.
- **`artifacts.monitor`:** optional. It replaces the patch's default monitor file for this variant. A variant whose worker cannot load the default sets its own.
- **`options`:** optional settings that only the variant's worker understands, for example attach points for eBPF. Tetragon has none.

**One variant per host.** A variant must cover every target of the patch on the host: every process, library build or JVM. Differences between targets are the job of the worker and the artifact, not of variant selection.

**A variant fits** when its worker is available on the host and its `when` holds. A variant whose worker does not exist, as `ebpf` today, never fits. A worker that cannot be reached is missing information, not a "no": the result is Unresolved.

**Selection by the agent.** Take the first variant, in manifest order, that fits. A variant without `when` fits whenever its worker is available, so it goes last. If the agent cannot decide on a variant, it stops there and the result is Unresolved; it does not move on to a later variant.

| Outcome | Meaning | Effect |
|---|---|---|
| Selected | One variant fits | Its file for the patch's mode is loaded |
| Not applicable | No variant fits | Nothing is loaded for this patch |
| Unresolved | A fact could not be read | Whatever is loaded stays |

The agent selects again on every policy change, on a new package version and periodically.

**Selection by the policy.** A variant named in the policy replaces the agent's choice. It must still fit: if it does not, the patch is not applicable. There is no fallback to another variant.

**Mode is not part of selection.** Changing the mode keeps the variant and changes only the file that is loaded.

### 1.5 Instance

A patch after its variant is resolved: one variant, one mode, one artifact. It is what the variant's worker is given to load.

| Field | Content |
|---|---|
| Name | Its name in the worker |
| Patch | The patch ID, `<package>/<patch>` |
| Package version | The version it was resolved from |
| Variant | The selected variant |
| Mode | `monitor` or `enforce` |
| Worker | The variant's worker |
| File | The variant's file for the mode, as a path on disk |
| Options | The variant's `options` |

- **All or nothing.** The worker accepts or rejects the instance as a whole. A rejection is an error on that patch; the agent does not try another variant.
- **Name.** The agent derives it from the patch ID, the package version, the mode, the content of the file and the options. The manifest names everything an instance depends on, so the name changes when one of them changes, and with nothing else.
- **Switch.** A change of mode, package version, file or options means a new instance. The old one is removed only after the new one is in effect (chapter 2).
- **Removal.** When a patch leaves the policy, its instance is removed.
- **Incidents.** An event raised by the instance belongs to its patch.

## 2. Assignment

A patch as the policy asked for it on this host. There is one per selected patch. It names the instance in effect, the instance replacing it and how far the switch got. A patch that is not in the policy has no assignment.

The **patch manager** owns everything below the policy:

```text
Patch manager
├── Policy                         the current policy
└── Packages
    └── Package  CVE-2024-2961
        ├── Patches                what the package offers
        └── Assignments            one per patch the policy selected
            └── block-gconv-module
                ├── active         the instance in effect
                └── candidate      the instance replacing it
```

### 2.1 Fields

| Field | Content |
|---|---|
| `patch` | The patch it represents |
| `requested` | The patch's entry in the policy: the mode and the optional variant |
| `active` | The instance in effect: the last one its worker reported in effect (4.2) |
| `candidate` | The instance replacing it, not yet in effect |
| `reason` | Why the switch started |
| `phase` | Where the assignment stands |
| `error` | Why the variant could not be resolved or the candidate failed |

### 2.2 Phases

| Phase | State | In effect |
|---|---|---|
| Switching | A candidate is loading | The active instance; nothing on a first install |
| Stable | The active instance is the wanted one; no candidate | The active instance |
| SwitchFailed | The candidate was rejected or is in error | The active instance; the error is reported |
| Unresolved | A fact could not be read | The active instance; nothing is removed |
| NotApplicable | No variant fits this host | Nothing |

### 2.3 Evaluation

On every policy change, on a new package version and periodically, the agent resolves the variant again (1.4). The result decides the next phase.

| Result | Next phase | Active instance |
|---|---|---|
| The instance already active | Stable | Kept; a pending candidate is dropped |
| A different instance | Switching | Kept until the candidate is in effect, then removed |
| Candidate rejected, or in error | SwitchFailed | Kept; retried on the next check |
| Unresolved | Unresolved | Kept |
| Not applicable | NotApplicable | Removed |

Three rules:

1. **Nothing is removed on missing information.** Only a definite result removes an instance.
2. **The active instance is removed only after its replacement is in effect.**
3. **A patch that leaves the policy** loses its assignment and its instances, from any phase.

### 2.4 Reasons

| Reason | A switch starts because |
|---|---|
| Install | There is no active instance yet |
| Promote | The requested mode went from monitor to enforce |
| Rollback | The requested mode went from enforce to monitor |
| Reselect | Same mode, another file: a new package version or another variant |

Every switch takes the same path through the phases. Only the reason differs.

## 3. Set-policy flow

Setting a policy has three parts. The caller waits only for the first.

```text
caller ── SetPolicy ──▶ 3.1 Accept ──▶ reply
                            │
                            ▼
                       3.2 Reconcile ──▶ 3.3 Follow up, on every check
```

### 3.1 Accept

1. **Parse and validate.** The shape, the modes, at least one patch per package, no empty names. An invalid policy is refused with the reason, and the current policy stays.
2. **Hand the policy to the patch manager.** It becomes the current policy and replaces the previous one, whatever its revision.
3. **Reply.** Accepted means "this is the desired state", not "it is running". What is running is read with `get-policy-status` (3.5).

Acceptance does not check that the packages, patches or variants exist. That shows later, on the assignment.

### 3.2 Reconcile

The patch manager does this for every patch that is in the new policy or already has an assignment.

1. **Load each package** from `<storage>/vp/<package>/manifest.yaml`.
2. **Align the assignments with the policy:**

   | The patch is | Its assignment |
   |---|---|
   | Newly in the policy | Created, reason Install |
   | Still in the policy | `requested` is updated |
   | No longer in the policy | Its instances are removed and it is dropped |

3. **Evaluate each assignment** (2.3). Resolve the variant; with the mode it gives the wanted instance. Compare it with the active one, and load it as the candidate if it differs.

A package that cannot be read, or a patch or variant name it does not define, leaves the assignment Unresolved with the error. Nothing is removed.

### 3.3 Follow up

On every periodic check:

- **Each worker's health is asked first** (4.3). An unreachable worker is skipped for the rest of the check.
- **Candidate in effect:** it becomes active, the old instance is removed, and the assignment is Stable.
- **Candidate rejected:** the assignment is SwitchFailed, the active instance stays, and the load is retried on the next check.
- **Active instance gone or broken:** it is installed again.
- **Every assignment is evaluated again,** because host facts and package versions can change.
- **A removal that fails** is tried again on every check until it succeeds.

### 3.4 Example

| Policy set | Result |
|---|---|
| `policy-example.json`: `CVE-2024-2961/block-gconv-module` in monitor | The assignment is created: Install, then Switching, then Stable |
| `policy-empty.json`: no packages | Its instance is removed and the assignment is dropped |

### 3.5 Policy status

`get-policy-status` returns the revision of the current policy and one entry per patch in it. Each entry is the patch with its assignment (2.1).

| Returned | Content |
|---|---|
| Revision | Of the current policy. Absent until a policy is set |
| Per patch | Package, patch, the package version as last read |
| Its assignment | Requested mode and variant, phase, reason, error, active instance, candidate instance |
| Per instance | Name, worker, package version, variant, mode, file |
| Awaiting removal | Instances that are no longer wanted and not removed yet |

The status is the patch manager's view at the moment of the call. Right after `set-policy` it can still show the previous policy for an instant.

### 3.6 What is implemented

| Part | State |
|---|---|
| 3.1 Accept | Implemented |
| 3.2 Reconcile, 3.3 Follow up | Implemented in the patch manager, against a worker interface, and tested with a fake worker |
| Chapter 4 Worker contract | Implemented |
| Chapter 5 Tetragon worker | Implemented, and tested against a fake Tetragon daemon. Not yet run against a real Tetragon |
| 3.5 Policy status | Implemented: RPC `GetPolicyStatus`, command `vp-cli get-policy-status` |
| 4.3 Worker health | Not implemented. In the code a worker is reachable when it answered `instances()` on the last check; there is no `health()` operation, no Degraded, no "since" time and no `get-status` command |

## 4. Worker contract

A worker loads instances on the host and answers the facts that variants depend on. The patch manager talks to every worker through the same six operations, so a new worker changes nothing in the chain, the assignment or the flow.

### 4.1 Operations

| Operation | Meaning |
|---|---|
| `kind` | The `worker` value of the variants it serves |
| `holds(facts)` | Whether the facts hold. They are facts of its own namespace. A fact it cannot read is an error, not a "no" |
| `load(instance)` | Load the instance (1.5) |
| `remove(name)` | Stop the instance from being in effect and release it. An instance that is not loaded counts as removed |
| `instances()` | Every instance it holds, by name, with its status and coverage |
| `health()` | Its health, with a reason and a line about itself (4.3) |

- **The worker receives the instance, not the patch.** The patch manager resolves the variant, the mode and the file once. A worker does not see the patch's other variants, the default monitor file or `when`, so two workers cannot resolve the same patch differently.
- **The file is a path on disk,** because some workers need the file itself and not its content.
- **`remove` takes only the name.** The worker knows what it loaded under that name, so a leftover instance can be removed even when its package can no longer be read.
- **A worker whose health is Unreachable** is missing information: its variants are Unresolved, and nothing is loaded or removed.

### 4.2 Status and coverage

| Status | Meaning | For the patch manager |
|---|---|---|
| Loading | Accepted; still attaching to at least one target | Wait |
| Armed | Ready, and there is no target on the host yet | In effect |
| Enabled | Attached to every current target; new targets are covered as they appear | In effect |
| Error | Rejected, or failed on at least one target | Not in effect |

- **In effect** means Enabled or Armed. A switch completes when the candidate is in effect.
- **Coverage** is "attached to N of M targets". A host-wide worker has a single target.

### 4.3 Worker health

Each worker reports its own health:

| Health | Meaning | For the patch manager |
|---|---|---|
| Healthy | It can be reached and can load | Proceed |
| Degraded | It works, with a stated limitation | Proceed; the reason is reported |
| Unreachable | It cannot be used now | Its patches are Unresolved; it is not called again in this check |

With the health come a reason, for Degraded and Unreachable, and a description: one line the worker writes about itself.

**How it is monitored:**

- **First, on every check.** The patch manager asks every worker for its health before anything else, every 10 seconds and on every policy change.
- **The worker decides** what healthy means for it.
- **A change is logged once,** when it happens.
- **An unreachable worker is asked again** on the next check, so it recovers without restarting the agent.

**How it is read:** `get-status` returns one entry per worker.

| Returned | Content |
|---|---|
| Worker | Its kind, for example `tetragon` |
| Health | Healthy, Degraded, Unreachable, or Unknown before the first check |
| Reason | Why it is Degraded or Unreachable |
| Since | When it entered this health |
| Checked | When it was last asked |
| Description | What the worker says about itself |
| Instances | How many instances it holds for the agent |

- **`get-status` reports the last check.** It does not contact the worker, so it answers at once even when a worker hangs.
- **It is about workers, not patches.** What each patch is doing is in `get-policy-status` (3.5).

## 5. Tetragon worker

The Tetragon worker serves `worker: tetragon`. Its artifact is a tracing policy file, which it loads into the Tetragon daemon over the daemon's local gRPC socket.

### 5.1 Tracing policy file

A plain Tetragon `TracingPolicy`. The author may write anything Tetragon permits: any number of hooks, of any kind, with any selectors and actions.

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: block-gconv-module          # replaced by the agent at load
spec:
  uprobes:
    - path: "/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so"
      symbols: ["gconv"]
      selectors:
        - matchActions:
            - action: Override
              argError: 6            # glibc maps this to EILSEQ
```

Two rules apply to the file:

1. **One tracing policy per file.**
2. **Host-level `TracingPolicy`,** not the namespaced kind.

The agent changes two things in the file and nothing else:

1. **`metadata.name`** is replaced with the instance name.
2. **Uprobe `path` values** get the prefix `TETRAGON_HOST_ROOT` when it is set, because a Tetragon that runs in a container sees the host's files under that root. Packages are written with the real host paths.

Nothing in the file is specific to virtual patching, so it can be tested alone with `tetra tracingpolicy add <file>`.

### 5.2 Operations

| Contract | Tetragon |
|---|---|
| `holds` | `GetInfo`: reads the capability the fact names |
| `load` | Reads the instance's file, sets the name, then `AddTracingPolicy`. The options are empty |
| `remove` | `DeleteTracingPolicy` |
| `instances` | `ListTracingPolicies`, limited to the tracing policies the agent loaded |
| `health` | Connects if needed, then `GetVersion`. Healthy, described by Tetragon's version and its socket; otherwise Unreachable with the reason. Never Degraded |

- **Facts:** `tetragon.uprobe_regs_change`, whether Tetragon can change registers in a uprobe.
- **Options:** none.
- **Connection:** the socket named by `TETRAGON_SOCKET`. The worker connects when first needed and reconnects after a failure, so Tetragon may start or restart after the agent.

### 5.3 Status

| Tetragon reports | Status |
|---|---|
| Enabled, with no error | Enabled |
| Loading or unloading | Loading |
| Anything else: load error, error, partially enabled, disabled, enabled with an error | Error |

- **Never Armed, coverage 1 of 1:** a tracing policy is host-wide.
- **Anything short of fully enabled is an Error,** because a patch must be a complete mitigation.

## 6. Open questions

| Question | Assumed in this document |
|---|---|
| Can the variant also be selected locally on the host? | No |
| Are monitor and enforce two files of one variant, or two variants? | Two files of one variant |
| May a patch have two instances during a switch? | Yes, until the new one is in effect |
| Who checks that a monitor file does not enforce? | The package build, not the agent |
| What if two patches of a CVE conflict when both enforce? | The operator's responsibility |
| Should the agent select a variant per target, for example two Java versions on one host? | No: one variant per host; the worker handles the differences between targets |
| What if a worker cannot run the old and the new instance together? | Not handled: the patch manager always overlaps. A replace operation would be added to the contract |
| What if a worker can only disable, not unload, as in a JVM? | Disabled counts as removed |
| What if someone switches an enforce tracing policy to monitor inside Tetragon? | Not detected: the instance is still reported Enabled |
| Are instances left by a previous run of the agent adopted? | No: the agent starts empty and loads again |
| What if a worker hangs instead of failing? | Each call waits for its deadline and delays the agent's one thread. It is only limited: an unreachable worker is called once per check |
| Should a change of worker health be sent outside the agent? | No: the log and `get-status` only |
