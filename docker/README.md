# Docker local network (3 nodes)

This compose setup runs 3 local CReamChain nodes (`node1`, `node2`, `node3`) on one Docker network.

## Before running
- Make sure Docker Desktop is running.
- This is a local MVP setup (TCP JSON-lines, no TLS/auth). It requires pre-provisioned public trust material under `provisioning/trust/` and per-node files under `provisioning/node-1/` and `provisioning/node-2/`. Never place the CA private key in these directories or mount it into validator containers. These mounted node provisioning directories still expose node private keys to the corresponding container; the entrypoint copies each key to its writable data volume. Unix key files must not be accessible by group/other users. Windows ACLs and host/volume encryption remain operator responsibilities.

## Provisioning files

Before starting, provision these files outside the node containers:

- `provisioning/trust/ca.pub` - trusted CA public key as hex (read from file by `init`, not exposed as a process argument).
- `provisioning/trust/revocations.json` - CA-signed `RevocationList` JSON for `creamchain-local` / `creamchain-main`.
- `provisioning/node-1/node.key` and `provisioning/node-2/node.key` - each node's Ed25519 private key as hex.
- Per-node `node-identity.txt` in `node-1/` and `node-2/`, containing `node-id|validator|serial|not-before|not-after`.
- `provisioning/node-1/node-certificate.json` and `provisioning/node-2/node-certificate.json` - corresponding CA-signed `NodeCertificate` JSON.

The compose mounts each node's provisioning directory into its own container, so use distinct matching certificates and keys. The entrypoint copies each node key into its writable data volume with mode `0600`; keep provisioning directories private on the Docker host.

The CLI does not yet include a CA/provisioning utility. Generate and sign this material in a separate trusted CA workflow. `init --provision-local-ca` is an explicit development-only mode and must not be used for validator deployments.

## Start
From `CReamChainCLI/`:

```powershell
docker compose up --build
```

Nodes/ports:
- `node1` (validator): `localhost:7001`
- `node2` (validator): `localhost:7002`
- `node3` (observer):  `localhost:7003`

## Useful commands (separate terminal)

Check status:
```powershell
docker compose exec node1 creamchain-cli --data-dir /data status
docker compose exec node2 creamchain-cli --data-dir /data status
docker compose exec node3 creamchain-cli --data-dir /data status
```

Submit tx to node1 and broadcast to configured peers. Provide the sender's Ed25519 public key in hex and a signature over the canonical transaction payload:
```powershell
# No transaction signing CLI is provided yet. Create the sender key/signature with a trusted offline tool.
docker compose exec node1 creamchain-cli --data-dir /data submit-tx --id tx1 --from "<sender-public-key-hex>" --to "<recipient-id>" --amount 10 --nonce 1 --signature "<signature-hex>" --broadcast
```

Propose block on node1 and broadcast:
```powershell
docker compose exec node1 creamchain-cli --data-dir /data propose-block --timestamp 1700000100 --block-nonce 0 --broadcast
```

Sync node2/node3 manually (if needed):
```powershell
docker compose exec node2 creamchain-cli --data-dir /data sync --peer node1:7001
docker compose exec node3 creamchain-cli --data-dir /data sync --peer node1:7001
```

## Stop / reset
```powershell
docker compose down
```

Full reset (including chain state/keys volumes):
```powershell
docker compose down -v
```
