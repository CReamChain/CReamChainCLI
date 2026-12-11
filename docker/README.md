# Docker local network (3 nodes)

This compose setup runs 3 local CReamChain nodes (`node1`, `node2`, `node3`) on one Docker network.

## Before running
- Make sure Docker Desktop is running.
- This is a local MVP setup with mandatory mutual TLS 1.3 for node-to-node traffic. It requires pre-provisioned public trust material under `provisioning/trust/`, per-node identity files under `provisioning/node-1/` and `provisioning/node-2/`, and transport TLS material under `provisioning/tls/`. Never place a CA private key in these directories or mount it into validator containers. Mounted node provisioning directories expose node private keys to the corresponding container; the entrypoint copies each key to its writable data volume. Unix key files must not be accessible by group/other users. Windows ACLs and host/volume encryption remain operator responsibilities.

## Provisioning files

Before starting, provision these files outside the node containers:

- `provisioning/trust/ca.pub` - trusted CA public key as hex (read from file by `init`, not exposed as a process argument).
- `provisioning/trust/revocations.json` - CA-signed `RevocationList` JSON for `creamchain-local` / `creamchain-main`.
- `provisioning/node-1/node.key` and `provisioning/node-2/node.key` - each node's Ed25519 private key as hex.
- Per-node `node-identity.txt` in `node-1/` and `node-2/`, containing `node-id|validator|serial|not-before|not-after`.
- `provisioning/node-1/node-certificate.json` and `provisioning/node-2/node-certificate.json` - corresponding CA-signed `NodeCertificate` JSON.
- `provisioning/tls/ca.pem` - transport CA certificate used to verify peer certificates.
- `provisioning/tls/node-1/cert.pem`, `node-1/key.pem`, and equivalent `node-2`/`node-3` files - per-node TLS certificate and private key. Certificates must contain the node hostname in SAN (`node1`, `node2`, or `node3`) for compose peer addresses.

The compose mounts each node's provisioning directory into its own container, so use distinct matching certificates and keys. The entrypoint copies the validator signing key into its data volume and refreshes `/data/tls.key` from the mounted transport key at startup, both with mode `0600`. Keep provisioning directories and data volumes private on the Docker host.

The CLI does not yet include a CA/provisioning utility. Generate and sign this material in a separate trusted CA workflow. `init --provision-local-ca` is an explicit development-only mode and must not be used for validator deployments. The transport CA and node TLS keys are separate from the block-signing CA and node keys. Each container mounts only the public transport CA certificate and its own TLS directory. Provisioning files are excluded from the Docker build context.

## Start
From `CReamChainCLI/`:

```powershell
docker compose up --build
```

Nodes/ports:
- `node1` (validator): `localhost:7001`
- `node2` (validator): `localhost:7002`
- `node3` (observer):  `localhost:7003`
- Observer HTTPS status: `https://node3:7443/v1/status`, published only on host `127.0.0.1`. Connect to that address with TLS server name `node3` and trust `provisioning/tls/ca.pem`. This read-only listener uses TLS 1.3 and accepts clients without a certificate. The node-to-node port uses mTLS.
- Observer block pages: `GET /v1/blocks?start=0&limit=64` on the same listener. Both query parameters are required. `start` is a zero-based block height and `limit` is between 1 and 64. The response contains the network manifest, signed revocation list, tip height and hash, blocks, and `next_start` (`null` at the end). Pages may contain fewer blocks to stay under 1 MiB. Each request uses the node's current state, so compare the tip and revocation list across pages when downloading a snapshot.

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
docker compose exec node1 creamchain-cli --data-dir /data submit-tx --id tx1 --from "<sender-public-key-hex>" --to "<recipient-id>" --amount 10 --nonce 1 --signature "<signature-hex>" --broadcast --tls-ca /provisioning/tls/ca.pem --tls-cert /provisioning/tls/node-1/cert.pem --tls-key /data/tls.key
```

Propose block on node1 and broadcast:
```powershell
$timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
docker compose exec node1 creamchain-cli --data-dir /data propose-block --timestamp $timestamp --block-nonce 0 --broadcast --tls-ca /provisioning/tls/ca.pem --tls-cert /provisioning/tls/node-1/cert.pem --tls-key /data/tls.key
```

Sync node2/node3 manually (if needed):
```powershell
docker compose exec node2 creamchain-cli --data-dir /data sync --peer node1:7001 --tls-ca /provisioning/tls/ca.pem --tls-cert /provisioning/tls/node-2/cert.pem --tls-key /data/tls.key
docker compose exec node3 creamchain-cli --data-dir /data sync --peer node1:7001 --tls-ca /provisioning/tls/ca.pem --tls-cert /provisioning/tls/node-3/cert.pem --tls-key /data/tls.key
```

## Stop / reset
```powershell
docker compose down
```

Full reset (including chain state/keys volumes):
```powershell
docker compose down -v
```
