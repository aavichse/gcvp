# Virtual patching POC for gc-detection

**Decision for review.** Run the host patch manager inside the existing Linux `gc-detection-agent` process (the “gc-detector” in the proposal). The aggregator tells a host **which package versions it should run**. Detection fetches the packages through the aggregator, determines **which variant applies here**, and owns apply, inspection and removal. Install Tetragon separately as a host service. Detection sends the selected `TracingPolicy` YAML to that service over its local Unix socket.

Use a private GC S3 bucket as the package origin. Keep the draft’s versioned tar.gz format. Publishing a package makes it available. Assigning its digest to an agent authorizes deployment. This lets GC publish a fix once and roll it out or withdraw it independently for each host.

## How the aggregator and gc-detection communicate

[Open the editable Excalidraw architecture diagram](virtual-patching-poc.excalidraw)

The host opens the existing TLS connection to its configured aggregator address. On a typical installation the wrapper uses port 443, the agent certificate and key, the GC CA, and the detection SNI (normally `guardicore-detection-server-v2`). The aggregator routes this connection to the Detection Agents Server (configured internal listener, default 8400). **Once connected, the aggregator calls commands on the agent over this same session.** The host initiates a second, short-lived HTTPS request for package bytes through the deployment service. These are separate connections even when they use the same public address. [Detection wrapper](../../agents/detection/package/detection_agent_wrapper.sh.in) · [Detection server](../../aggregator/services/detection/protocol/detection_agents_server.py) · [Port defaults](../../aggregator/scripts/__init__.py) · [Existing osquery download path](../../agents/detection/framework/da_osquery.c)

```mermaid
sequenceDiagram
    participant D as Host / gc-detection-agent
    participant A as Aggregator / Detection Agents Server
    participant H as Aggregator / package endpoint
    participant S as GC S3 bucket
    participant T as Host / Tetragon
    D->>A: Open detection TLS session and advertise VP capability
    A->>D: vp-set-policy(revision, desired packages)
    D-->>A: Accepted revision after saving desired state
    D->>H: HTTPS GET assigned package by digest
    opt Aggregator cache miss
        H->>S: GetObject for approved package key
        S-->>H: Versioned archive
    end
    H-->>D: Archive bytes
    D->>D: Verify package, collect facts, select variant
    D->>T: AddTracingPolicy(selected YAML)
    D->>T: ListTracingPolicies
    T-->>D: Observed policy state and mode
    A->>D: vp-get-status
    D-->>A: Revision and per-package observed results
```

The diagram shows the Tetragon variant. A native variant uses its local worker at the same point. For the integrated POC, an operator supplies a revisioned assignment file on the aggregator and reads the aggregator’s last status snapshot. In the target system Management supplies assignments and receives snapshots through an extension to the existing Detection Server management API. The S3 bucket stores artifacts only. [Management connection and plugin lifecycle](../../aggregator/services/detection/run.py)

### Proposed control contract

| Exchange | Owner and behavior |
| --- | --- |
| Capability | Add `vp-v1` to supported features on VP-enabled Linux agents. Extend the aggregator handshake and gate its VP plugin on that feature. A missing Tetragon service is a runtime worker error on a capable agent. Older agents continue their ordinary detection session. |
| `vp-set-policy` | Aggregator → agent on connect, assignment change and reconnect. Send a full snapshot with a monotonically increasing per-agent revision and entries containing package ID, version, archive SHA-256 and byte size. Return the accepted revision after atomic persistence. Download and apply run asynchronously. |
| Replay and withdrawal | Equal revision and identical contents acknowledge the previous acceptance. Reject conflicting contents at the same revision and stale revisions. Omission from a newer complete snapshot withdraws that package. An explicit empty list withdraws all. A missing or unreadable assignment file on the aggregator triggers an error and preserves the last assignment. |
| `vp-get-status` | Aggregator → agent after acceptance, on reconnect and periodically. Return accepted revision, last completed reconciliation revision, and one record per desired or pending-removal package. The aggregator saves the reply under the authenticated agent UUID with its own receipt time. A disconnected host’s last observation is marked stale. |
| Status fields | Report package ID, desired version and digest, selected variant, worker, observed active version or unknown, state, reason and last check time. Keep the draft’s terminal outcomes `applied`, `not-applicable` and `failed`. Use `pending` during work and a `removed` record for confirmed withdrawal. Retain that record through polling until a later accepted revision supersedes it. A failed replacement can report the previous version as still active. |

Sample assignment payload (digest and size are illustrative). The authenticated session identifies the host.

```json
{
  "revision": 42,
  "packages": [{
    "id": "POC-0001",
    "version": "1.0.0",
    "sha256": "1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d1a2b3c4d",
    "size": 24576
  }]
}
```

**Implementation seams.** Define the two commands in the detection CJAPI schema, advertise support from detection, add typed calls to the aggregator’s `DetectionAgent`, and implement a detection plugin with `agent_enter`, assignment refresh and bounded status polling. FIM already sends per-agent policy on entry and update. The VP revision and status records belong to the VP plugin. For failover, each aggregator serving the test agent must receive the same authoritative revisions and package catalog. [CJAPI schema](../../agents/detection/cjapi_schema.json) · [Feature advertisement](../../agents/detection/framework/da_commands.c) · [Aggregator handshake and commands](../../aggregator/services/detection/protocol/detection_agent.py) · [FIM plugin](../../aggregator/services/detection/plugins/fim_policy_plugin.py)

### Package delivery through GC S3

1. A GC publisher builds an archive containing `manifest.yaml`, `artifacts/` and optional `probes/`. Publish it under an immutable key such as `vp/packages/<id>/<version>/<sha256>.tar.gz`. The release catalog binds ID, version, size and digest. The bucket name, region and read identity are deployment configuration.
2. Add a deployment HTTPS route such as `GET /vp/v1/packages/<sha256>` at the agent’s selected aggregator. Use the deployment SNI and verified server certificate. Authenticate the requesting agent and authorize the digest against its assignment. As an integration gate, verify that the deployment ingress forwards a trusted client-certificate identity to this route and that the VP downloader presents the agent certificate. The current osquery route is a routing precedent and allows unauthenticated downloads. [Guest Installer routes](../../aggregator/services/guest_installer/web_server.py) · [Deployment SNI](../../agents/include/deployment-configurations.h)
3. The package service resolves a catalog entry and reads the approved S3 prefix using a deployment-provisioned read identity. Cache verified files by digest, coalesce concurrent misses, and serve a bounded response. Agent hosts require aggregator connectivity only. Private or offline installations can pre-stage the same digest in the aggregator cache.
4. Detection enforces the assigned size limit and SHA-256 before unpacking into a private staging directory. Reject traversal, links, device files and oversized expansion. Verify manifest identity and version, then promote the directory atomically. A cache miss during an S3 outage leaves an update pending retry and preserves a healthy active version. For this POC the trusted assignment pins the archive digest. Publisher signature verification is a separate production requirement, especially for packages carrying native code.

## Host integration and worker lifecycle

Start one Linux-only, opt-in VP reconciler from `detection_agent_init`. On cleanup, stop accepting work, cancel timed operations and join the worker thread. Persist accepted assignments, worker handles and observations under a VP subdirectory of the agent storage path. Reconcile from disk on startup. Use an independent enable setting following the FIM configuration pattern. A Tetragon outage must leave FIM, osquery and detection RPC responsive. Build VP sources and dependencies behind a Linux feature gate. The packaged detection service must be enabled on the POC hosts. [Lifecycle](../../agents/detection/framework/da_main.c) · [FIM configuration pattern](../../agents/detection/framework/da_fim_policy.c) · [Detection build](../../agents/detection/CMakeLists.txt) · [Service registration](../../agents/detection/package/detection.conf.in)

| Worker | Detection supplies | Evidence used by the reconciler |
| --- | --- | --- |
| Tetragon | Render the selected artifact as one validated `cilium.io/v1alpha1` `TracingPolicy`. Send it as the `yaml` field of `AddTracingPolicy` via a local adapter. Pin and test the client API against the installed daemon. Give each owned policy a deterministic name derived from package, variant and effective content. | Inspect using `ListTracingPolicies`. Require enabled state, enforcement mode and all required hooks healthy where exposed. Remove by recorded identity with `DeleteTracingPolicy`, then confirm absence. Check an independent, harmless behavioral canary in the lab to catch attachment loss that the daemon inventory misses. [Tetragon API](https://tetragon.io/docs/reference/grpc-api/) · [Enforcement modes](https://tetragon.io/docs/concepts/tracing-policy/mode/) |
| Native eBPF | POC-0001’s reviewed object, target build ID and resolved attachment point. Detection’s Linux worker loads it and records the owned link and program identities. | Inspect the live kernel link against the intended target and program. Define pinning and ownership before testing daemon restart. Remove only owned links and pins. |
| uprobe-override | POC-0001’s declarative rule for the older-kernel test host. A preinstalled, kernel-compatible module exposes a proposed add/inspect/remove interface with a stable rule ID. | Read back the live rule and target identity. Missing module, denied privileges or unsupported ABI produce an explicit diagnostic. This interface and both native workers are implementation dependencies. |

The Tetragon service owns its kernel programs. Provision it separately on the POC VM and verify access to its privileged local socket under the **actual detection service UID**. For the first lab run use the existing privileged Linux deployment mode. Qualifying the unprivileged service configuration requires a reviewed socket authorization or narrow privileged adapter. Keep direct native load privileges separately scoped. Check memory and CPU against the detection wrapper’s configured limits. If using an in-process C++ gRPC client, declare the dependency explicitly for the Linux VP build: the current top-level build discovers gRPC under Kubernetes support. [Tetragon package installation](https://tetragon.io/docs/installation/package/) · [Socket configuration](https://tetragon.io/docs/reference/daemon-configuration/) · [Agent wrapper](../../agents/detection/package/detection_agent_wrapper.sh.in) · [Agent build](../../agents/CMakeLists.txt)

### Tetragon policy for CVE-2021-4034

On an affected polkit host, gc-detection sends this YAML to Tetragon over the local gRPC socket. It denies every execution resolving to `/usr/bin/pkexec`, including legitimate use. [Policy file](virtual-patching-examples/cve-2021-4034-pkexec.yaml)

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: gc-vp-cve-2021-4034-pkexec
spec:
  lsmhooks:
    - hook: bprm_check_security
      args:
        - index: 0
          type: linux_binprm
      selectors:
        - matchArgs:
            - index: 0
              operator: Equal
              values:
                - /usr/bin/pkexec
          matchActions:
            - action: Override
              argError: -13  # EACCES
```

### Applicability, replacement and recovery

See [VP package management and reconciliation](virtual-patching-package-management.md) for the SQLite schema, state machines and worked upgrade examples.

- Keep the supplied `vp/v1alpha1` manifest shape and ordered variants. Use one target per POC package. Evaluate vendor package revision, architecture, kernel, binary build ID and actual worker capabilities. The draft’s 6.18 split selects two lab images. Each image must pass the relevant hook and worker preflight. An eligible host with a missing worker reports a failure with the missing prerequisite.
- Run a package probe only after package verification, as a bounded, least-privileged read-only subprocess. Accept only its declared string facts from one JSON object. Treat timeout, malformed output and unresolved facts as failed discovery. Only a confirmed fixed/absent target or a definitive variant mismatch warrants automatic removal. Revalidate build identity immediately before attaching.
- Serialize work per package. Reconcile on startup, new revision, target exec and an interval. For the POC, subscribe to Tetragon process-exec events, coalesce by target, and rescan after stream reconnect. The interval also runs while the stream is unavailable. The existing detection reactor currently ignores `Execve`. Target exec triggers a recheck for subsequent operations and offers no first-exec protection by itself. [Detection reactor](../../agents/detection/framework/da_event_reactor.cpp) · [Tetragon event API](https://tetragon.io/docs/reference/grpc-api/)
- Compare the desired digest, variant and target build identity with **live** worker state on every recheck. Repair missing owned attachments even if the assignment revision is unchanged. Journal the intended handle before changing the worker. After a timeout or crash, inspect before retrying. Never adopt or delete an unrelated policy on a name collision.
- Stage a replacement, confirm its health, then retire the old handle when both can safely coexist. For competing return overrides, retain the previous rule and report a replacement conflict until the worker supports a verified swap or a tested rollback sequence. After a partial transition, report both handles until cleanup completes. A transient disconnect from the aggregator preserves desired state and local reconciliation. An explicit withdrawal, including disabling VP on a managed host, reconciles to empty before stopping the manager.

## POC milestones and acceptance

| Milestone | Demonstration and pass condition |
| --- | --- |
| 1. Delivery and Tetragon | Enable one Linux agent and assign a package on the aggregator. Observe accepted revision, an S3-backed cache miss, verified host download and selected YAML reaching the separately installed worker. Use a harmless test binary and protected test operation. Confirm baseline success, denial under policy, an unrelated operation still succeeding and restoration on withdrawal. Read each outcome from the aggregator. |
| 2. Original toy package | Run POC-0001 on one 6.18+ image and one earlier supported image. Record kernel configuration, build IDs, selected native worker and observed outcomes. Demonstrate the protection on a running fixture. Replace it with the fixed build and verify automatic removal and `not-applicable`. Detach the owned rule or link out of band and verify restoration within one configured recheck interval plus apply time on an applicable build. |
| 3. Sudo policy feasibility | For CVE-2021-3156, use vendor package status including backports. On the pinned Tetragon and kernel versions, establish that the policy can distinguish the intended condition and deny it before the vulnerable operation. Use inert classification fixtures and normal sudo/sudoedit regression cases. Record unsupported selector or timing as a feasibility failure. A successfully loaded YAML or passing toy test alone leaves CVE coverage unverified. [Vendor package status](https://ubuntu.com/security/CVE-2021-3156) · [Tetragon selectors and actions](https://tetragon.io/docs/concepts/tracing-policy/selectors/) |
| 4. Recovery and compatibility | Repeat a revision, send an older one, corrupt an archive, stop Tetragon, restart detection mid-apply, and reconnect through another aggregator. Observe one owned effective patch after recovery, the last verified protection during download failure, and accurate failed/stale status while unavailable. Verify a legacy agent receives zero VP commands and FIM/keepalive continue during a slow download. |

The JVM, config and script workers, the OpenSSH and OpenSSL packages, and the management UI/backend remain follow-on work from the draft. Removal belongs to each worker. The POC package can contribute a resolver for facts but has no custom loader or unloader. Before interpreting a demo as deployment-ready, record the tested Tetragon release, kernel configurations, package ingress authentication result, maximum repair time and detection resource usage.
