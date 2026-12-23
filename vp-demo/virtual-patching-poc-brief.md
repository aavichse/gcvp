# Virtual patching POC

`gc-detection-agent` owns the patch lifecycle on each Linux host. The aggregator assigns packages and tracks results. [Architecture diagram](virtual-patching-poc.png) · [Editable Excalidraw](virtual-patching-poc.excalidraw)

## How it works

1. **Assign.** The host opens its detection TLS session. The aggregator reads a local assignment file and sends `vp-set-policy` with the revision, package versions, sizes and SHA-256 digests. The agent saves the revision and acknowledges receipt.
2. **Download.** The agent fetches the archive by digest over a separate HTTPS connection to the aggregator. On a cache miss, the aggregator reads it from private GC S3.
3. **Select.** The agent verifies and unpacks the package on disk, reads `manifest.yaml` and checks host facts. It runs any declared probe, such as `probes/inspect-polkit`, and reads JSON facts from stdout. The first matching variant wins.
4. **Apply.** The agent sends policy YAML to the separately installed Tetragon service over local gRPC or loads the selected native eBPF object. The design also allows a native `uprobe-override` worker. The JVM agent is planned for a later phase.
5. **Reconcile and report.** On startup, target exec or timer, the agent checks live worker state, restores missing protection and removes rules when the target is fixed or the assignment is withdrawn. The aggregator polls `vp-get-status` over the detection session for the observed result.

## Tetragon package · CVE-2021-4034

### `manifest.yaml` — gc-detection input

The probe reports host facts. The proposed `deb_version_lt` predicate uses Debian package-version ordering. Once the installed revision reaches the vendor fix, gc-detection removes the policy on recheck. [Package manifest](virtual-patching-examples/CVE-2021-4034/manifest.yaml) · [Ubuntu advisory](https://ubuntu.com/security/notices/USN-5252-1)

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2021-4034
  version: "1.0.0"
  summary: Quarantine pkexec on affected Ubuntu 20.04 hosts
target:
  binary: /usr/bin/pkexec
requires:
  arch: [x86_64]
facts:
  probes:
    - name: inspect-polkit
      exec: probes/inspect-polkit
      timeout: 5s
      provides: [os.release, polkit.revision, pkexec.path]
  recheck:
    - {"on": exec}
    - {"on": interval, every: 1h}
variants:
  - name: quarantine-pkexec
    when: >-
      os.release == 'ubuntu:20.04' &&
      pkexec.path == '/usr/bin/pkexec' &&
      deb_version_lt(polkit.revision, '0.105-26ubuntu1.2')
    worker: tetragon
    artifact: artifacts/pkexec.yaml
```

### `artifacts/pkexec.yaml` — Tetragon input

When the variant matches, gc-detection sends this file to the local Tetragon service. [Policy file](virtual-patching-examples/CVE-2021-4034/artifacts/pkexec.yaml)

```yaml
# Direct Tetragon input. Enable only on a host with affected polkit and BPF LSM.
# Quarantines every execution resolving to /usr/bin/pkexec, including legitimate use.
# Other installed paths need their own entries. Remove after the vendor update.
# https://access.redhat.com/security/vulnerabilities/RHSB-2022-001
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

## Native eBPF package YAML · CVE-2021-26708

For the upstream Linux 5.10.12 x86-64 lab build, the proposed worker attaches the packaged object to `socket_create`. It denies new userspace VSOCK sockets. Built-in kernel facts suffice. [Package manifest](virtual-patching-examples/CVE-2021-26708/manifest.yaml) · [eBPF source](virtual-patching-examples/CVE-2021-26708/artifacts/deny_vsock.bpf.c)

```yaml
apiVersion: vp/v1alpha1
kind: PatchPackage
metadata:
  id: CVE-2021-26708
  version: "1.0.0"
  summary: Block new userspace VSOCK sockets on the affected lab kernel
target: {kernel: linux-stable, versions: "=5.10.12"}
requires: {kernel: "=5.10.12", arch: [x86_64]}
facts:
  probes: []
  recheck:
    - {"on": interval, every: 1h}
variants:
  - name: deny-userspace-vsock
    when: "kernel == 5.10.12"
    worker: ebpf
    artifact: artifacts/deny_vsock.bpf.o
    attach:
      - {lsm: socket_create, program: deny_vsock}
```
