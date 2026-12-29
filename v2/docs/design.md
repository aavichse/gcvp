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
- **Valid:** every variant names an existing file for each mode, and no file path leaves the package directory. Every fact in a `when` is a known host fact with a well-formed value, or a fact of the variant's own worker (1.4).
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
- **ID.** `<package>/<patch>`, for example `CVE-2024-2961/block-gconv-module`. It never changes with the version, variant or mode. Status, counters and incidents are reported per patch ID (chapter 6).

### 1.4 Variant

One implementation of a patch for a class of hosts. All variants of a patch are the same mitigation.

- **`worker`:** which worker loads the variant (chapter 4). Required. `tetragon` today; `ebpf` is reserved, and other workers, such as one for the JVM, can follow.
- **`when`:** the facts that must hold, as a map of fact names to required values. Optional. Every fact must hold. A fact is one of two kinds:
  - **A host fact.** Its name starts with `host.`, as in `host.kernel`, and the agent answers it. Any variant may use one (see Host facts, below).
  - **A worker fact.** Its name starts with the variant's own worker, as in `tetragon.uprobe_regs_change`, and that worker answers it.
- **`artifacts.enforce`:** the file loaded in enforce mode. Required.
- **`artifacts.monitor`:** optional. It replaces the patch's default monitor file for this variant. A variant whose worker cannot load the default sets its own.
- **`options`:** optional settings that only the variant's worker understands, for example attach points for eBPF. Tetragon has none.

**One variant per host.** A variant must cover every target of the patch on the host: every process, library build or JVM. Differences between targets are the job of the worker and the artifact, not of variant selection.

**A variant fits** when its worker is available on the host and its `when` holds. A variant whose worker does not exist, as `ebpf` today, never fits. A worker that cannot be reached is missing information, not a "no": the result is Unresolved.

**Host facts are asked first.** A host fact that does not hold is a definite "no", even when the variant's worker cannot be reached: an `aarch64` variant does not fit an `x86_64` host, whatever the state of Tetragon.

**Selection by the agent.** Take the first variant, in manifest order, that fits. A variant without `when` fits whenever its worker is available, so it goes last. If the agent cannot decide on a variant, it stops there and the result is Unresolved; it does not move on to a later variant.

| Outcome | Meaning | Effect |
|---|---|---|
| Selected | One variant fits | Its file for the patch's mode is loaded |
| Not applicable | No variant fits | Nothing is loaded for this patch |
| Unresolved | A fact could not be read | Whatever is loaded stays |

The agent selects again on every policy change, on a new package version and periodically.

**Selection by the policy.** A variant named in the policy replaces the agent's choice. It must still fit: if it does not, the patch is not applicable. There is no fallback to another variant.

**Mode is not part of selection.** Changing the mode keeps the variant and changes only the file that is loaded.

**Host facts.** What the agent reads about the host it runs on. They are the same for every worker.

| Fact | Read from | Value | Holds when |
|---|---|---|---|
| `host.kernel` | `uname`, the release | A version condition | Every bound holds |
| `host.arch` | `uname`, the machine | A name, as the kernel writes it: `x86_64`, `aarch64` | It is equal |
| `host.distro` | `/etc/os-release`: `ID` and `ID_LIKE` | A name, in lowercase: `debian`, `ubuntu`, `rhel` | `ID` or an entry of `ID_LIKE` is equal |
| `host.distro_version` | `/etc/os-release`: `VERSION_ID` | A version condition | Every bound holds |

```yaml
variants:
  - name: debian-x86
    worker: tetragon
    when: {host.arch: x86_64, host.distro: debian, host.kernel: ">=5.15"}
    artifacts:
      enforce: artifacts/deny-gconv-debian.yaml
  - name: lib64
    worker: tetragon
    when:
      host.arch: [x86_64, aarch64]
      host.distro: [rhel, fedora]
      host.distro_version: ">=8"
    artifacts:
      enforce: artifacts/deny-gconv-lib64.yaml
```

- **A list means any of.** The value of a host fact may be a list, and the fact then holds when any entry does. The facts of a `when` must still all hold.
- **Version condition.** A quoted string of one or more bounds, separated by spaces: `">=5.15 <6.8"`. The operators are `>=`, `>`, `<=`, `<` and `=`, and a bound without an operator means `=`. Every bound must hold.
- **Compared as numbers, as far as the bound is written.** `=6.8` holds for 6.8.0 and for 6.8.12, `<6.8` up to 6.7, and `>6.8` from 6.9. What follows the numbers, as `-1033-oem` in `6.17.0-1033-oem`, is ignored.
- **Family.** `host.distro: debian` holds on Debian and on Ubuntu, whose `ID_LIKE` is `debian`. `host.distro: ubuntu` holds on Ubuntu and on what derives from it.
- **No version.** A host without `VERSION_ID`, as a rolling distribution, holds no `host.distro_version` condition. That is a "no", not missing information.
- **Unreadable is missing information.** When the agent cannot read `/etc/os-release`, or `/usr/lib/os-release` in its place, the result is Unresolved.
- **A kernel version is the upstream number.** Distributions backport fixes and features, so `host.kernel` says less on its own than with `host.distro` beside it.
- **Unknown names are refused.** The agent knows every host fact, so a manifest that names another one, or gives a value of the wrong shape, is invalid (1.2). Its package cannot be read and its patches are Unresolved (3.2).
- **Read on every check,** because a distribution can be upgraded while the agent runs. What was last read is in `get-status` (4.3).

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
- **Incidents and counters.** An event raised by the instance belongs to its patch, and so do the instance's counters (chapter 6).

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
- **Counters are read** from each reachable worker (6.3). Incidents do not wait for the check: they arrive on the incident channel (4.4).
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
| 1.4 Host facts, and the host in `get-status` (4.3) | Implemented in the patch manager, and tested with a fake worker and an injected host. Run on a real host without Tetragon; not yet run with a variant loaded into a real Tetragon |
| 3.5 Policy status | Implemented: RPC `GetPolicyStatus`, command `vp-cli get-policy-status` |
| 4.3 Worker health | Implemented: operation `health()`, RPC `GetStatus`, command `vp-cli get-status` |
| Chapter 6 Reports | Implemented: RPC `GetReport`, command `vp-cli get-report`. Tested with a fake worker and a fake Tetragon daemon. Not yet run against a real Tetragon |
| 4.4 Incident channel | Implemented: operation `attach`, and the VP thread files each incident as it arrives |
| 6.6 Incident ring, 6.7 Live stream | Implemented: RPCs `GetIncidents` and `WatchIncidents`, command `vp-cli get-incidents`, with `--follow` for the stream. Tested over the gRPC socket with a fake worker |

## 4. Worker contract

A worker loads instances on the host and answers its own facts, the worker facts that variants depend on. The patch manager talks to every worker through the same seven operations, so a new worker changes nothing in the chain, the assignment or the flow.

### 4.1 Operations

| Operation | Meaning |
|---|---|
| `kind` | The `worker` value of the variants it serves |
| `holds(facts)` | Whether the facts hold. They are only the facts of its own namespace. A fact it cannot read is an error, not a "no" |
| `load(instance)` | Load the instance (1.5) |
| `remove(name)` | Stop the instance from being in effect and release it. An instance that is not loaded counts as removed |
| `instances()` | Every instance it holds, by name, with its status, coverage and counters (6.3) |
| `attach(channel)` | Take the channel it sends its incidents to (4.4). Called once, when the worker is registered |
| `health()` | Its health, with a reason and a line about itself (4.3) |

- **The worker receives the instance, not the patch.** The patch manager resolves the variant, the mode and the file once. A worker does not see the patch's other variants, the default monitor file or `when`, so two workers cannot resolve the same patch differently.
- **A worker never sees a host fact.** The patch manager answers the `host.` facts itself (1.4) and passes on only the worker's own, so no worker implements them and no two workers can answer them differently.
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

**How it is read:** `get-status` returns the host and one entry per worker.

| Returned | Content |
|---|---|
| Kernel | The release, as `uname` gives it |
| Architecture | The machine, as `uname` gives it |
| Distro | `ID`, and the entries of `ID_LIKE` |
| Distro version | `VERSION_ID`. Absent when the host has none |
| Error | Why the host facts could not be read. Absent when they were |

The host is what the agent last read for the host facts (1.4), so it shows why a variant was or was not selected. Then, per worker:

| Returned | Content |
|---|---|
| Worker | Its kind, for example `tetragon` |
| Health | Healthy, Degraded, Unreachable, or Unknown before the first check |
| Reason | Why it is Degraded or Unreachable |
| Since | When it entered this health |
| Checked | When it was last asked |
| Description | What the worker says about itself |
| Instances | How many instances it holds for the agent |
| Incidents dropped | How many of its incidents found the incident channel full (4.4) |

- **`get-status` reports the last check.** It does not contact the worker, so it answers at once even when a worker hangs.
- **It is about the host and the workers, not patches.** What each patch is running is in `get-policy-status` (3.5), and what it did is in `get-report` (6.5).

### 4.4 Incident channel

Every worker sends its incidents to one channel, and the patch manager is its only reader.

```text
Tetragon worker ── GetEvents stream ──┐
eBPF worker ────── ring buffer ───────┼─▶ incident channel ─▶ patch manager
JVM worker ─────── its own socket ────┘
```

What a worker sends for one hit:

| Field | Content |
|---|---|
| Instance | The name of the instance that raised it. The only key |
| Time | When the worker saw the hit |
| Action | What the instance did, in the worker's words |
| Process, parent | PID, UID and binary |
| Detail | Where it was hit, as names and values in the worker's words |

- **One channel for all workers.** It is a queue inside the agent. The patch manager owns it and gives each worker a sender with `attach`.
- **A worker only translates.** How it gets its own events is its business: a stream, a ring buffer, a socket. What it sends is the same for every worker.
- **A worker pushes.** It sends each incident as soon as it has it. The patch manager never asks for incidents.
- **No patch ID.** A worker does not send the patch, the package version, the variant or the mode. The patch manager adds them (6.4), so the incidents of every worker are completed in one place and a worker keeps no table of its own.
- **The worker's kind is added by the sender,** which knows the worker it was given to.
- **Sending never waits.** The channel holds 1,024 incidents. When it is full, the incident is dropped and counted for that worker, so a flood can stall neither a worker nor the patch manager.
- **An unreachable worker** sends nothing, and nothing is asked of it.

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
| `instances` | `ListTracingPolicies`, limited to the tracing policies the agent loaded. The counters come from the same answer (5.4) |
| `attach` | Keeps the channel. A task reads `GetEvents`, filtered to the names of the tracing policies the agent loaded, and sends each event to the channel as an incident (5.4) |
| `health` | Connects if needed, then `GetVersion`. Healthy, described by Tetragon's version and its socket; otherwise Unreachable with the reason. Never Degraded |

- **Facts:** `tetragon.uprobe_regs_change`, whether Tetragon can change registers in a uprobe. Its value is `true` or `false`, never a list. Host facts are not the worker's (4.1).
- **Options:** none.
- **Connection:** the socket named by `TETRAGON_SOCKET`. The worker connects when first needed and reconnects after a failure, so Tetragon may start or restart after the agent.
- **Tetragon may stop at any moment.** A write to a Tetragon that is gone is an error on that call, and the worker is Unreachable until it answers again. The agent ignores SIGPIPE for this: its `main` is C, where such a write would otherwise end the process.

### 5.3 Status

| Tetragon reports | Status |
|---|---|
| Enabled, with no error | Enabled |
| Loading or unloading | Loading |
| Anything else: load error, error, partially enabled, disabled, enabled with an error | Error |

- **Never Armed, coverage 1 of 1:** a tracing policy is host-wide.
- **Anything short of fully enabled is an Error,** because a patch must be a complete mitigation.

### 5.4 Counters and incidents

Tetragon counts in the kernel what each tracing policy did and returns the counts with `ListTracingPolicies`.

| Counter | Tetragon counts | Exact |
|---|---|---|
| `hits` | `post`: events the tracing policy posted | No: a lower bound |
| `override` | `override`: calls it failed | Yes |
| `signal` | `signal`: signals it sent, kill included | Yes |

- **`hits` is a lower bound.** Tetragon counts an event after rate limiting, and only when the event was written. A tracing policy that sets `rateLimit` or `NoPost`, or an event lost under load, lowers it.
- **Incidents** are the events of `GetEvents`. Each event carries the tracing policy's name, which is the instance name.
- **Action of an incident:** `post`, `override` or `signal`, as Tetragon reports it on the event.
- **Detail of an incident:** the function for a kprobe or an LSM hook; the library and the symbol for a uprobe; the subsystem and the event for a tracepoint; the library, the provider and the probe for a USDT probe. A library is reported with its host path, without `TETRAGON_HOST_ROOT`.
- **One event stream,** for exactly the tracing policies the agent loaded. Without one, there is no stream.
- **The stream is opened again** when the set of tracing policies changes, and 2 seconds after it breaks. Incidents raised in between are lost; the counters are not.
- **Each event is sent to the incident channel** as soon as it is translated (4.4). The worker keeps none.
- **A Tetragon that returns no counts** gives an instance no counters.

## 6. Reports

What each instance did: its **counters** and its **incidents**. `get-policy-status` reports what is loaded (3.5); this chapter reports what happened.

| | Incident | Counter |
|---|---|---|
| What it is | The record of one hit, with its detail | How many hits there were |
| Answers | Who did it, and when | How often |
| Size | Bounded: the most recent are kept | Fixed |

The agent counts every hit and keeps only the most recent incidents, so a patch on a busy path cannot fill the agent.

```text
worker ──▶ incident channel ──▶ patch manager ──┬──▶ last 100 of each patch ◀── get-report
           (4.4)                completes it    └──▶ incident ring (6.6)    ◀── get-incidents,
                                (6.4)                                            also live (6.7)
```

### 6.1 Key and snapshot

- **The instance name is the key.** A worker reports counters and incidents by instance name (1.5). The patch manager looks the name up to find the patch.
- **Everything is reported per patch ID.** The instance name changes with the mode, the package version and the file; the patch ID does not (1.3).
- **Every record carries a snapshot of its instance:** the name, package version, variant and mode, copied when the record is made. A record stays complete after its instance is removed.
- **The mode comes from the snapshot,** not from the event. An incident is a monitor incident because a monitor instance raised it.

### 6.2 Instance record

The patch manager keeps one record per instance.

| Field | Content |
|---|---|
| Instance | The snapshot |
| `since` | When the instance was loaded |
| `until` | When it was removed. Absent while it is loaded |
| Counters | Its counters, as last read |

- **A record starts when its instance is first seen in effect,** or with its first incident if that comes sooner (6.4). An instance that never took effect, such as a rejected candidate, has no record.
- **A record ends when its worker no longer holds the instance.** An instance that is loaded again, under the same name, starts a new record and counts from zero.
- **A record is kept after its instance is removed,** so a patch still shows its monitor counts after a promote.
- **Kept while the patch is in the policy,** for its last 8 instances.
- **In memory only.** After an agent restart the records start again, and `since` shows it.

### 6.3 Counters

A map of named counters per instance.

| Counter | Meaning | Counted by |
|---|---|---|
| `hits` | How many times the instance was hit | The worker. Every worker reports it |
| Any other name | What the instance did on a hit, for example `override` and `signal` for Tetragon (5.4) | The worker |
| `binaries` | Distinct binaries in the instance's incidents, up to 1,000 | The patch manager |

- **Read on every check,** with the instance's status.
- **A counter starts at zero with its instance.** A promote is a new instance, so monitor and enforce counts are never mixed.
- **A counter can be a lower bound.** Each worker's chapter says which of its counters are exact (5.4). `binaries` is always a lower bound, because it is counted from incidents.
- **The patch's counters are a roll-up** of its instance records, per mode: each counter is added up, and `binaries` counts the distinct binaries of the mode.

### 6.4 Incidents

The patch manager takes each incident from the incident channel (4.4) and completes it.

| Field | Content | From |
|---|---|---|
| Run | The agent's run: its start time. It changes when the agent restarts | The patch manager |
| Sequence | Counts from 1 within a run, in the order incidents were filed | The patch manager |
| Patch | The patch ID | The patch manager |
| Instance | The snapshot | The patch manager |
| Worker | The kind of the worker that raised it, so that the action and the detail can be read | The channel |
| Time | When the worker saw the hit | The worker |
| Action | What the instance did, in the worker's words (5.4) | The worker |
| Process, parent | PID, UID and binary | The worker |
| Detail | Where it was hit, in the worker's words (5.4) | The worker |

```json
{
  "run": 1798538400000,
  "sequence": 42,
  "patch": "CVE-2024-2961/block-gconv-module",
  "instance": {
    "name": "vp-cve-2024-2961-block-gconv-module-9d04e1a6c5f8",
    "package_version": "2.0.0",
    "variant": "override",
    "mode": "enforce"
  },
  "worker": "tetragon",
  "time": "2026-12-29T10:07:40Z",
  "action": "override",
  "process": { "pid": 4377, "uid": 1000, "binary": "/usr/bin/iconv" },
  "parent": { "pid": 4301, "uid": 1000, "binary": "/bin/bash" },
  "detail": { "library": "/usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so", "symbol": "gconv" }
}
```

- **Filed as it arrives,** not on the periodic check.
- **The patch is found from the instance name:** first in the instance records (6.2), then among the instances the patch manager holds: active, candidate and awaiting removal. An incident of an instance that has no record yet starts its record.
- **An unknown name is dropped,** and gets no sequence number. That is an instance of a patch that already left the policy.
- **A late incident,** from an instance that was already removed, still finds its record.
- **During a switch both instances report.** One hit can give two incidents, each under its own instance. Nothing is deduplicated.
- **Kept twice,** each time complete, so reading it later never depends on its instance:
  - the most recent 100 of each patch, for `get-report` (6.5). They are dropped when the patch leaves the policy;
  - the incident ring, for a consumer that wants every incident (6.6), also live (6.7).

### 6.5 Report

`get-report` returns one entry per patch in the current policy. `get-report <patch>` returns one patch, by its patch ID, and fails for a patch that is not in the policy.

| Returned | Content |
|---|---|
| Per patch | Package, patch, and its counters per mode |
| Its instance records | Snapshot, `since`, `until`, counters (6.2) |
| Its incidents | The most recent, newest first (6.4) |

```text
CVE-2024-2961/block-gconv-module
  monitor: hits 214, binaries 2
  enforce: hits 3, binaries 1, override 3
  instances:
    vp-cve-2024-2961-block-gconv-module-3fa91c0e7b42
      monitor, variant override, package version 2.0.0
      2026-12-29 10:00:00Z to 2026-12-29 10:05:00Z
      hits 214, binaries 2
    vp-cve-2024-2961-block-gconv-module-9d04e1a6c5f8
      enforce, variant override, package version 2.0.0
      2026-12-29 10:05:00Z to now
      hits 3, binaries 1, override 3
  incidents, newest first:
    2026-12-29 10:07:40.025Z  enforce  override  /usr/bin/iconv (pid 4377, uid 1000)
      library /usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so, symbol gconv
      parent /bin/bash (pid 4301, uid 1000)
```

`vp-cli` shows `hits` always, and the other counters when they are not zero. Times are in UTC.

- **`get-report` does not contact a worker.** The counters are those of the last check; the incidents are those filed so far.
- **Its incidents are the last 100 of each patch,** so a quiet patch keeps its incidents whatever the other patches do. A consumer that wants every incident reads the ring (6.6).

### 6.6 Incident ring

The last 4,096 incidents of all patches, in sequence order. A consumer reads it at its own pace with `get-incidents`, RPC `GetIncidents`, over the agent's local socket.

| Asked | Content |
|---|---|
| Run | The run of the last incident the consumer saw. Absent on its first call |
| After | The sequence of the last incident it saw. Absent on its first call |
| Patch | Optional: a patch ID, to get only that patch's incidents |

| Returned | Content |
|---|---|
| Run | The agent's current run |
| Incidents | Those after the asked sequence, oldest first, at most 500 |
| Lost | How many incidents after the asked sequence are no longer in the ring |
| Next | The sequence to ask after next time: everything up to it was returned or did not match |

The consumer keeps the run and "next" of its last answer, and asks again from there.

| The consumer asks | It receives |
|---|---|
| With no run and no sequence | Everything in the ring |
| From sequence N of the current run | The incidents after N |
| From sequence N, which the ring no longer holds | What the ring holds, and how many were lost in between |
| From another run, or from a sequence the agent never gave | Everything in the ring. The agent restarted: what the earlier run still held is gone |

- **A consumer never slows the agent.** The agent keeps no state per consumer and waits for none. A slow consumer only loses the incidents the ring let go, and is told how many.
- **A sequence with no run** is taken as one of the current run.
- **With a patch,** only that patch's incidents are returned. "Lost" still counts the incidents of every patch.
- **The ring outlives the policy.** An incident stays until newer ones replace it, also after its patch left the policy.
- **A busy patch can fill the ring.** The counters still count every hit, and `get-report` still shows the last 100 of every patch.
- **In memory only.** After an agent restart the ring is empty, the run is new and the sequence starts at 1.

### 6.7 Live stream

`get-incidents --follow`, RPC `WatchIncidents`: the ring, read live. The consumer asks once, as in 6.6, and the answers keep coming on one stream.

```text
consumer ── WatchIncidents: run, after, patch ──▶ agent
         ◀── what the ring holds after "after"
         ◀── each new incident, as it is filed
         ◀── ...
```

- **First what is kept, then live.** The stream starts with what `GetIncidents` would return for the same question, then sends each new incident as the patch manager files it.
- **Every message is an answer of 6.6:** run, incidents, lost and next. A consumer handles the stream and the plain call the same way.
- **In sequence order, with no gaps,** unless a message says how many were lost.
- **To resume,** the consumer opens a new stream from the run and "next" of the last message it received.
- **The consumer sets the pace.** The agent keeps only the consumer's place in the ring, and reads the ring again when the consumer has taken the previous message. A consumer that falls behind the ring gets "lost" in its next message; it delays neither the agent nor another consumer.
- **It ends** when the consumer closes it or the agent stops.

`vp-cli get-incidents [<patch>] [--after N] [--follow]` shows each incident under its sequence and patch ID:

```text
#42  2026-12-29 10:07:40.025Z  CVE-2024-2961/block-gconv-module  enforce  override  /usr/bin/iconv (pid 4377, uid 1000)
       library /usr/lib/x86_64-linux-gnu/gconv/ISO-2022-CN-EXT.so, symbol gconv
       parent /bin/bash (pid 4301, uid 1000)
```

## 7. Open questions

| Question | Assumed in this document |
|---|---|
| Are counters and incidents kept across an agent restart? | No: they are in memory and start again. The run tells a consumer that it happened |
| Are reports pushed outside the agent? | No: a consumer on the host asks, with `get-report`, `get-incidents` or its live stream |
| Can one worker's flood crowd the others out of the incident channel? | Yes: one bounded channel. The drops are counted per worker |
| Does a worker send the patch ID with an incident? | No: only the instance name. The patch manager adds the rest |
| Is the action a common vocabulary across workers? | No: the worker's words, with the worker's kind on each incident |
| Does `binaries` count binaries or processes? | Binaries |
| Can a package author define a counter? | Not yet. Tetragon also counts per selector that has a `label`, which could name one |
| Is one hit during a switch reported twice? | Yes, once per instance |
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
