#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${DATA_DIR:-/data}"
NODE_ID="${NODE_ID:-node-1}"
ROLE="${ROLE:-validator}" # validator|observer
LISTEN_ADDR="${LISTEN_ADDR:-0.0.0.0:7001}"
TRUSTED_CA_ID="${TRUSTED_CA_ID:-local-ca}"
CERT_SERIAL="${CERT_SERIAL:-cert-${NODE_ID}}"
CERT_NOT_BEFORE="${CERT_NOT_BEFORE:-0}"
CERT_NOT_AFTER="${CERT_NOT_AFTER:-18446744073709551615}"
TIMESTAMP="${TIMESTAMP:-1700000000}"
PEERS="${PEERS:-}" # comma-separated host:port
SYNC_PEER="${SYNC_PEER:-}" # host:port

mkdir -p "$DATA_DIR"

# Multi-node local setup: share one CA key via mounted volume.
# If CA key exists in /shared-ca/ca.key but not in node data dir, copy it before init.
if [[ -f "/shared-ca/ca.key" && ! -f "$DATA_DIR/ca.key" ]]; then
  cp /shared-ca/ca.key "$DATA_DIR/ca.key"
fi

if [[ ! -f "$DATA_DIR/state.json" ]]; then
  echo "[entrypoint] initializing node $NODE_ID ($ROLE)"
  creamchain-cli --data-dir "$DATA_DIR" init \
    --trusted-ca-id "$TRUSTED_CA_ID" \
    --node-id "$NODE_ID" \
    --role "$ROLE" \
    --cert-serial "$CERT_SERIAL" \
    --cert-not-before "$CERT_NOT_BEFORE" \
    --cert-not-after "$CERT_NOT_AFTER" \
    --timestamp "$TIMESTAMP"

  # First node can publish its CA key for others.
  if [[ ! -f "/shared-ca/ca.key" && -f "$DATA_DIR/ca.key" ]]; then
    cp "$DATA_DIR/ca.key" /shared-ca/ca.key || true
  fi
fi

# Configure peers (idempotent in effect; duplicates avoided by command).
IFS=',' read -r -a PEER_ARR <<< "$PEERS"
for p in "${PEER_ARR[@]}"; do
  p_trim="$(echo "$p" | xargs || true)"
  if [[ -n "$p_trim" ]]; then
    creamchain-cli --data-dir "$DATA_DIR" peer-add --addr "$p_trim" || true
  fi
done

if [[ -n "$SYNC_PEER" ]]; then
  echo "[entrypoint] initial sync from $SYNC_PEER"
  # Retry a few times because peer may still be starting.
  for i in $(seq 1 20); do
    if creamchain-cli --data-dir "$DATA_DIR" sync --peer "$SYNC_PEER"; then
      break
    fi
    echo "[entrypoint] sync attempt $i failed, retrying..."
    sleep 1
  done
fi

echo "[entrypoint] starting serve on $LISTEN_ADDR"
exec creamchain-cli --data-dir "$DATA_DIR" serve --listen "$LISTEN_ADDR"
