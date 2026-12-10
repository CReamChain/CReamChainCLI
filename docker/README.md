# Docker local network (3 nodes)

This compose setup runs 3 local CReamChain nodes (`node1`, `node2`, `node3`) on one Docker network.

## Before running
- Make sure Docker Desktop is running.
- This is a local MVP setup (TCP JSON-lines, no TLS/auth, shared local CA key volume).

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

Submit tx to node1 and broadcast to configured peers:
```powershell
docker compose exec node1 creamchain-cli --data-dir /data submit-tx --id tx1 --from alice --to bob --amount 10 --nonce 1 --signature demo --broadcast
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
