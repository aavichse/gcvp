# Virtual patching demo

[Patch manager implementation](patch-manager.md) · [POC architecture](virtual-patching-poc.md) · [Reconciliation design](virtual-patching-package-management.md)

## Run `gc-detection-agent` with TLS

```
  Terminal 1 — the fake aggregator (type commands here):
  C=~/guardicore-vp/agents/agent-common/tests/certs  openssl s_server -quiet -accept 127.0.0.1:18443 \
    -cert $C/test_server_cert.pem -key $C/test_server_key.pem -CAfile $C/test_ca.pem -Verify 1

  Terminal 2 — the agent, connecting to it:
  A=~/guardicore-vp/agents; C=$A/agent-common/tests/certs; R=/tmp/gc-detection-root
  docker run --rm -it --net=host -v $A:$A -v $R:$R -e GC_ROOT=$R \    gcpregistry.guardi:80/guardicore-14123419/gc-infrastructure-images/abb/linux-generic-amd64:r28.7 \
    $A/cmake-agent-build-linux-generic-amd64-release/gc-detection-agent -m tcp-tls -p 127.0.0.1:18443 \
    -r guardicore-detection-server-v2 -A $C/test_ca.pem -C $C/test_cert.pem -K $C/test_key.pem \
    -v -l $R/logs/detection-tls.log
```
