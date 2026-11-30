# Protected device bindings

This branch adds an opt-in immutable registry for devices whose owner and overlay addresses must remain fixed. It is based on Headscale v0.29.7.

Set `HEADSCALE_PROTECTED_NODES_FILE` to an absolute regular-file path. The registry has version `1` and a `nodes` array. Each entry contains `nodeId`, `ownerId`, `machineKeySha256`, and `ips`. Generate registry entries from trusted local state and keep the registry private. The digest covers the public machine-key string; raw private keys do not belong in this registry.

When enabled, startup validates the registry against current devices and address pools. The guard rejects deletion, ownership or address changes, tags and ephemeral conversion for protected devices. Node-key rotation remains allowed for the same identity. Policy updates cannot grant unregistered static overlay sources or broad ranges. Explicit deny-all and identity-based policies remain valid.

The guard is loaded once at startup. Registry edits require a planned restart. An unset environment variable leaves the upstream behavior unchanged; an invalid configured registry stops startup.

All test identities and network addresses added by this branch are synthetic. No deployment registry, service configuration, credentials, or runtime evidence is included.

Run the affected native packages with the pinned Go toolchain:

```sh
GOTOOLCHAIN=go1.27.3 GOMAXPROCS=4 CGO_ENABLED=0 go test -p 4 ./hscontrol/state ./hscontrol/db ./hscontrol/types ./hscontrol/policy/v2
```
