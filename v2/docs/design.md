# Virtual Patching POC - Tetragon integration

**Status:** draft · v2, a clean redesign, not compatible with `vp/v1alpha1`

## 1. Virtual Patching Chain

A **policy** assigns **packages** to a host. A package is one CVE and contains **patches**. A patch is one complete mitigation and contains **variants**. Exactly one variant runs per patch, as one **instance**: a single tracing policy loaded in Tetragon.

| Level | What it is | How many | Chosen by |
|---|---|---|---|
| **Policy** | The desired state of a host: which packages, which patches, which mode | One per host | Operator |
| **Package** | One CVE: an ID, a version and its patches | Any number per policy | Policy |
| **Patch** | One complete mitigation of the CVE | One or more per package | Policy |
| **Variant** | One implementation of a patch for a class of hosts | Exactly one per patch | Agent, unless the policy names one |
| **Instance** | One tracing policy loaded in Tetragon | One per patch | Follows from variant and mode |

```text
Policy  revision 45
└── Package  CVE-2024-2961
    └── Patch  block-gconv-module      mode enforce, from the policy
        └── Variant  override          selected by the agent
            └── Instance               artifacts/override-gconv.yaml, loaded in Tetragon
```

In this document **policy** always means the operator's file. The Tetragon file is always called a **tracing policy**.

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
- **One tracing policy.** All the hooks of the mitigation are in the single tracing policy it loads.
- **Several per CVE.** The policy may select more than one, each with its own mode.
- **Default monitor.** `artifacts.monitor` on the patch is the monitor file of every variant, so it is written once.
- **ID.** `<package>/<patch>`, for example `CVE-2024-2961/block-gconv-module`. It never changes with the version, variant or mode. Status and incidents are reported per patch ID.

### 1.4 Variant

One implementation of a patch for a class of hosts. All variants of a patch are the same mitigation.

- **`worker`:** what loads the variant: `tetragon` or `ebpf`. Required. Only `tetragon` is implemented; `ebpf` is reserved, and this document describes `tetragon` only.
- **`when`:** the host facts that must hold. Optional. The first fact is `tetragon.uprobe_regs_change`.
- **`artifacts.enforce`:** the tracing policy file for enforce mode. Required.
- **`artifacts.monitor`:** optional. It replaces the patch's default monitor file for this variant.

**A variant fits** when its worker is available on the host and its `when` holds. An `ebpf` variant never fits today. A Tetragon worker that is not connected is missing information, not a "no": the result is Unresolved.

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

A patch after its variant is resolved: one variant, one mode, one file. It is loaded in Tetragon as one tracing policy.

- **File.** The selected variant's artifact for the patch's mode.
- **All or nothing.** Tetragon accepts or rejects the tracing policy as a whole. A rejection is an error on that patch; the agent does not try another variant.
- **Name.** The agent names the loaded tracing policy from the patch ID, the package version, the mode and the file's digest, so it recognises its own instances after a restart.
- **Switch.** A change of mode, package version or file means a new instance. The old one is removed only after the new one is enabled (chapter 2).
- **Removal.** When a patch leaves the policy, its instance is removed.
- **Incidents.** An event from any hook of the instance belongs to its patch.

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
| `active` | The instance in effect: the last one Tetragon reported enabled |
| `candidate` | The instance replacing it, not yet enabled |
| `reason` | Why the switch started |
| `phase` | Where the assignment stands |
| `error` | Why the variant could not be resolved or the candidate failed |

### 2.2 Phases

| Phase | State | In effect |
|---|---|---|
| Switching | A candidate is loading | The active instance; nothing on a first install |
| Stable | The active instance is the wanted one; no candidate | The active instance |
| SwitchFailed | The candidate was rejected or did not become enabled | The active instance; the error is reported |
| Unresolved | A fact could not be read | The active instance; nothing is removed |
| NotApplicable | No variant fits this host | Nothing |

### 2.3 Evaluation

On every policy change, on a new package version and periodically, the agent resolves the variant again (1.4). The result decides the next phase.

| Result | Next phase | Active instance |
|---|---|---|
| The instance already active | Stable | Kept; a pending candidate is dropped |
| A different instance | Switching | Kept until the candidate is enabled, then removed |
| Candidate rejected, or not enabled | SwitchFailed | Kept; retried on the next check |
| Unresolved | Unresolved | Kept |
| Not applicable | NotApplicable | Removed |

Three rules:

1. **Nothing is removed on missing information.** Only a definite result removes an instance.
2. **The active instance is removed only after its replacement is enabled.**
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

- **Candidate enabled:** it becomes active, the old instance is removed, and the assignment is Stable.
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
| Tetragon worker | Not implemented. No worker is connected in the running agent, so every Tetragon variant is Unresolved with "the tetragon worker is not available" and nothing is loaded |
| 3.5 Policy status | Implemented: RPC `GetPolicyStatus`, command `vp-cli get-policy-status` |

## 4. Tracing policy file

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

Three rules apply to the file:

1. **One tracing policy per file.**
2. **`metadata.name` belongs to the agent.** It is replaced with the instance name.
3. **Host-level `TracingPolicy`,** not the namespaced kind.

Nothing in the file is specific to virtual patching, so it can be tested alone with `tetra tracingpolicy add <file>`.

## 5. Open questions

| Question | Assumed in this document |
|---|---|
| Can the variant also be selected locally on the host? | No |
| Are monitor and enforce two files of one variant, or two variants? | Two files of one variant |
| May a patch have two instances during a switch? | Yes, until the new one is enabled |
| Who checks that a monitor file does not enforce? | The package build, not the agent |
| What if two patches of a CVE conflict when both enforce? | The operator's responsibility |
| What are the artifacts of an `ebpf` variant, and does the patch's default monitor apply to it? | Not defined until eBPF is implemented |
