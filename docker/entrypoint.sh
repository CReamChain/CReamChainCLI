#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${DATA_DIR:-/data}"
NODE_ID="${NODE_ID:-node-1}"
ROLE="${ROLE:-validator}" # validator|observer
LISTEN_ADDR="${LISTEN_ADDR:-0.0.0.0:7001}"
TRUSTED_CA_ID="${TRUSTED_CA_ID:-local-ca}"
NETWORK_ID="${NETWORK_ID:-creamchain-local}"
CHAIN_ID="${CHAIN_ID:-creamchain-main}"
TRUSTED_CA_PUBLIC_KEY_FILE="${TRUSTED_CA_PUBLIC_KEY_FILE:-/provisioning/trust/ca.pub}"
NODE_CERTIFICATE_FILE="${NODE_CERTIFICATE_FILE:-/provisioning/node-${NODE_ID#node-}/node-certificate.json}"
NODE_PRIVATE_KEY_FILE="${NODE_PRIVATE_KEY_FILE:-/provisioning/node-${NODE_ID#node-}/node.key}"
REVOCATION_LIST_FILE="${REVOCATION_LIST_FILE:-/provisioning/trust/revocations.json}"
PEERS="${PEERS:-}" # comma-separated host:port
SYNC_PEER="${SYNC_PEER:-}" # host:port
TLS_CA_FILE="${TLS_CA_FILE:-/provisioning/trust/tls-ca.pem}"
TLS_CERT_FILE="${TLS_CERT_FILE:-/provisioning/$NODE_ID/tls-cert.pem}"
TLS_KEY_FILE="${TLS_KEY_FILE:-/provisioning/$NODE_ID/tls.key}"

for file in "$TLS_CA_FILE" "$TLS_CERT_FILE" "$TLS_KEY_FILE"; do
  if [[ ! -f "$file" || ! -r "$file" || ! -s "$file" ]]; then
    echo "[entrypoint] missing, empty or unreadable TLS file: $file" >&2
    exit 1
  fi
done
mkdir -p "$DATA_DIR"
if [[ -L "$TLS_KEY_FILE" ]]; then
  echo "[entrypoint] TLS private key source must not be a symlink" >&2
  exit 1
fi
TLS_KEY_RUNTIME="$DATA_DIR/tls.key"
tls_key_tmp="$(mktemp "$DATA_DIR/.tls.key.XXXXXX")"
trap 'rm -f -- "$tls_key_tmp"' EXIT
install -m 0600 "$TLS_KEY_FILE" "$tls_key_tmp"
mv -fT -- "$tls_key_tmp" "$TLS_KEY_RUNTIME"
trap - EXIT
tls_args=(--tls-ca "$TLS_CA_FILE" --tls-cert "$TLS_CERT_FILE" --tls-key "$TLS_KEY_RUNTIME")
if [[ "$ROLE" == validator && ! -f "$DATA_DIR/node.key" ]]; then
  install -m 0600 "$NODE_PRIVATE_KEY_FILE" "$DATA_DIR/node.key"
fi

if [[ ! -f "$DATA_DIR/state.json" ]]; then
  echo "[entrypoint] initializing node $NODE_ID ($ROLE)"
  init_args=(--trusted-ca-id "$TRUSTED_CA_ID" --node-id "$NODE_ID" --role "$ROLE"
    --network-id "$NETWORK_ID" --chain-id "$CHAIN_ID"
    --trusted-ca-public-key-file "$TRUSTED_CA_PUBLIC_KEY_FILE"
    --revocation-list-file "$REVOCATION_LIST_FILE")
  if [[ "$ROLE" == validator ]]; then
    NODE_IDENTITY="$(<"$NODE_IDENTITY_FILE")"
    NODE_IDENTITY="${NODE_IDENTITY%$'\r'}"
    IFS='|' read -r provisioned_node_id provisioned_role provisioned_serial provisioned_not_before provisioned_not_after <<< "$NODE_IDENTITY"
    if [[ "$provisioned_node_id" != "$NODE_ID" || "$provisioned_role" != "$ROLE" ]]; then
      echo "[entrypoint] node identity material does not match configured NODE_ID/ROLE" >&2
      exit 1
    fi
    init_args+=(--cert-serial "$provisioned_serial" --cert-not-before "$provisioned_not_before" --cert-not-after "$provisioned_not_after")
    init_args+=(--node-certificate-file "$NODE_CERTIFICATE_FILE")
  fi
  creamchain-cli --data-dir "$DATA_DIR" init "${init_args[@]}"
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
    if creamchain-cli --data-dir "$DATA_DIR" sync --peer "$SYNC_PEER" "${tls_args[@]}"; then
      break
    fi
    if [[ "$i" == 20 ]]; then
      echo "[entrypoint] initial sync failed after $i attempts" >&2
      exit 1
    fi
    echo "[entrypoint] sync attempt $i failed, retrying..."
    sleep 1
  done
fi

echo "[entrypoint] starting serve on $LISTEN_ADDR"
if [[ -z "${HTTPS_STATUS_LISTEN:-}" ]]; then
  exec creamchain-cli --data-dir "$DATA_DIR" serve --listen "$LISTEN_ADDR" "${tls_args[@]}"
fi

creamchain-cli --data-dir "$DATA_DIR" serve --listen "$LISTEN_ADDR" "${tls_args[@]}" &
node_pid=$!
creamchain-cli --data-dir "$DATA_DIR" serve-status --listen "$HTTPS_STATUS_LISTEN" \
  --tls-cert "$TLS_CERT_FILE" --tls-key "$TLS_KEY_RUNTIME" &
status_pid=$!
trap 'kill "$node_pid" "$status_pid" 2>/dev/null || true' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
wait -n "$node_pid" "$status_pid"
