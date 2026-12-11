use crate::commands::CommandError;
use crate::network::{self, NetResponse};
use crate::tls;
use crate::{Blockchain, NetworkManifest};

mod checkpoint;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const STATUS_PATH: &str = "/v1/status";
const BLOCKS_PATH: &str = "/v1/blocks";
const MAX_HEADERS: usize = 8192;
const MAX_STATUS_BODY: usize = 8192;

pub fn serve(
    data_dir: &Path,
    listen: &str,
    cert: &Path,
    key: &Path,
) -> Result<String, CommandError> {
    let config = tls::https_server_config(cert, key).map_err(http_error)?;
    network::serve_https_status(data_dir, listen, config)
}

pub(crate) fn handle_client(
    data_dir: &Path,
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    deadline: Instant,
) -> Result<(), CommandError> {
    let mut stream = tls::server_stream(socket, config, deadline).map_err(http_error)?;
    let headers = read_headers(&mut BufReader::new(&mut stream)).map_err(http_error)?;
    let request = headers.split("\r\n").next().unwrap_or_default();
    let (status, body) = match request.split(' ').collect::<Vec<_>>().as_slice() {
        ["GET", STATUS_PATH, "HTTP/1.0" | "HTTP/1.1"] => match network::node_status(data_dir) {
            response @ NetResponse::Status { .. } => {
                let body = serde_json::to_vec(&response).map_err(http_error)?;
                if body.len() <= MAX_STATUS_BODY {
                    ("200 OK", body)
                } else {
                    unavailable()
                }
            }
            _ => unavailable(),
        },
        ["GET", target, "HTTP/1.0" | "HTTP/1.1"]
            if target.split('?').next() == Some(BLOCKS_PATH) =>
        {
            blocks_response(data_dir, target)?
        }
        ["GET", _, "HTTP/1.0" | "HTTP/1.1"] => {
            ("404 Not Found", br#"{"error":"not found"}"#.to_vec())
        }
        [_, _, "HTTP/1.0" | "HTTP/1.1"] => (
            "405 Method Not Allowed",
            br#"{"error":"only GET is supported"}"#.to_vec(),
        ),
        _ => (
            "400 Bad Request",
            br#"{"error":"invalid request"}"#.to_vec(),
        ),
    };
    let mut reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    )
    .into_bytes();
    reply.extend(body);
    network::write_bounded(&mut stream, &reply, deadline).map_err(http_error)
}

fn unavailable() -> (&'static str, Vec<u8>) {
    (
        "503 Service Unavailable",
        br#"{"error":"status unavailable"}"#.to_vec(),
    )
}

fn blocks_response(data_dir: &Path, target: &str) -> Result<(&'static str, Vec<u8>), CommandError> {
    let Some((start, limit)) = page_parameters(target) else {
        return Ok((
            "400 Bad Request",
            br#"{"error":"invalid page parameters"}"#.to_vec(),
        ));
    };
    let Ok(state) = crate::storage::load_state(data_dir) else {
        return Ok(unavailable());
    };
    if start >= state.chain.len() {
        return Ok((
            "404 Not Found",
            br#"{"error":"start height is out of range"}"#.to_vec(),
        ));
    }
    match network::chain_response_from_state(state, start, limit) {
        Ok(page) => {
            let body = serde_json::to_vec(&page).map_err(http_error)?;
            Ok(("200 OK", body))
        }
        Err(_) => Ok(unavailable()),
    }
}

fn page_parameters(target: &str) -> Option<(usize, usize)> {
    let (_, query) = target.split_once('?')?;
    let mut start = None;
    let mut limit = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let value = value.parse().ok()?;
        match key {
            "start" if start.is_none() => start = Some(value),
            "limit" if limit.is_none() => limit = Some(value),
            _ => return None,
        }
    }
    let limit =
        limit.filter(|limit| (1..=crate::limits::MAX_BLOCKS_PER_CHAIN_PAGE).contains(limit))?;
    Some((start?, limit))
}

pub fn fetch(
    address: SocketAddr,
    server_name: &str,
    ca: &Path,
) -> Result<NetResponse, CommandError> {
    match fetch_response(address, server_name, ca, STATUS_PATH, MAX_STATUS_BODY)? {
        response @ NetResponse::Status { .. } => Ok(response),
        _ => Err(http_error("unexpected status payload")),
    }
}

pub fn fetch_blocks(
    address: SocketAddr,
    server_name: &str,
    ca: &Path,
    start: usize,
    limit: usize,
) -> Result<NetResponse, CommandError> {
    let target = format!("{BLOCKS_PATH}?start={start}&limit={limit}");
    match fetch_response(
        address,
        server_name,
        ca,
        &target,
        network::MAX_JSON_LINE_BYTES,
    )? {
        page @ NetResponse::Chain { start: actual, .. } if actual == start => Ok(page),
        _ => Err(http_error("unexpected chain page payload")),
    }
}

#[derive(Debug)]
pub struct VerifiedChain {
    chain: Blockchain,
    manifest: NetworkManifest,
    revocations: crate::RevocationList,
}

impl VerifiedChain {
    pub fn chain(&self) -> &Blockchain {
        &self.chain
    }

    pub fn manifest(&self) -> &NetworkManifest {
        &self.manifest
    }

    /// Require the update to preserve the previously verified history and revocations.
    pub fn check_update_from(&self, previous: &Self) -> Result<(), String> {
        if self.manifest != previous.manifest {
            return Err("Devnet manifest changed during this Wallet session.".into());
        }
        if !network::chain_extends(previous.chain.blocks(), self.chain.blocks()) {
            return Err("The observer returned a shorter or divergent chain.".into());
        }
        if !self.revocations.is_successor_of(&previous.revocations) {
            return Err(
                "The observer's revocation list conflicts with the previously verified list."
                    .into(),
            );
        }
        Ok(())
    }
}

/// Verify the observer's complete snapshot against a separately trusted manifest.
pub fn fetch_verified_chain(
    address: SocketAddr,
    server_name: &str,
    ca: &Path,
    trusted_manifest: &NetworkManifest,
) -> Result<VerifiedChain, CommandError> {
    trusted_manifest.validate().map_err(http_error)?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let snapshot = network::collect_chain_pages(|start| {
        if Instant::now() >= deadline {
            return Err(http_error("chain download timed out"));
        }
        fetch_blocks(
            address,
            server_name,
            ca,
            start,
            crate::limits::MAX_BLOCKS_PER_CHAIN_PAGE,
        )
    })?;
    verify_snapshot(trusted_manifest, snapshot)
}

fn verify_snapshot(
    manifest: &NetworkManifest,
    snapshot: network::ChainSnapshot,
) -> Result<VerifiedChain, CommandError> {
    if &snapshot.manifest != manifest {
        return Err(http_error(
            "observer manifest does not match the trusted devnet manifest",
        ));
    }
    snapshot
        .revocations
        .verify(
            &manifest.trusted_ca_id,
            &manifest.trusted_ca_public_key,
            &manifest.network_id,
            &manifest.chain_id,
        )
        .map_err(http_error)?;
    let chain = Blockchain::from_blocks_authorized(
        &manifest.trusted_ca_id,
        &manifest.trusted_ca_public_key,
        &manifest.network_id,
        &manifest.chain_id,
        snapshot.blocks,
        &snapshot.revocations,
    )
    .map_err(http_error)?;
    manifest
        .validate_genesis(&chain.blocks()[0])
        .map_err(http_error)?;
    Ok(VerifiedChain {
        chain,
        manifest: manifest.clone(),
        revocations: snapshot.revocations,
    })
}

fn fetch_response(
    address: SocketAddr,
    server_name: &str,
    ca: &Path,
    target: &str,
    max_body: usize,
) -> Result<NetResponse, CommandError> {
    let name = network::tls_server_name(&address.to_string(), Some(server_name))?;
    let config = tls::https_client_config(ca).map_err(http_error)?;
    let timeout = Duration::from_secs(5);
    let deadline = Instant::now() + timeout;
    let socket = TcpStream::connect_timeout(&address, timeout).map_err(http_error)?;
    let mut stream = tls::client_stream(socket, config, name, deadline).map_err(http_error)?;
    let host = match server_name.parse::<std::net::Ipv6Addr>() {
        Ok(_) => format!("[{server_name}]"),
        Err(_) => server_name.to_owned(),
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
        address.port()
    );
    network::write_bounded(&mut stream, request.as_bytes(), deadline).map_err(http_error)?;
    let mut reader = BufReader::new(stream);
    let headers = read_headers(&mut reader).map_err(http_error)?;
    let mut lines = headers.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if !matches!(status.split(' ').nth(1), Some("200")) {
        return Err(http_error(format!("unexpected status response: {status}")));
    }
    let mut lengths = lines.filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("content-length")
            .then_some(value.trim())
    });
    let length = lengths
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= max_body && lengths.next().is_none())
        .ok_or_else(|| http_error("missing or invalid Content-Length"))?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(http_error)?;
    serde_json::from_slice(&body).map_err(http_error)
}

fn read_headers(reader: &mut impl BufRead) -> io::Result<String> {
    let mut headers = Vec::new();
    let mut limited = reader.take(MAX_HEADERS as u64);
    while limited.read_until(b'\n', &mut headers)? != 0 {
        if headers.ends_with(b"\r\n\r\n") {
            return String::from_utf8(headers)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "incomplete or oversized HTTP headers",
    ))
}

fn http_error(error: impl std::fmt::Display) -> CommandError {
    CommandError::InvalidInput(format!("HTTPS read API: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_signing_key, verifying_key_to_hex};
    use crate::{Block, RevocationList};

    #[test]
    fn verified_chain_update_rejects_revocation_rollback_at_same_height() {
        let key = generate_signing_key().unwrap();
        let manifest = NetworkManifest::new("test-ca", verifying_key_to_hex(&key.verifying_key()));
        let mut initial = RevocationList::new();
        let sign = |list: &mut RevocationList| {
            list.sign(
                &manifest.trusted_ca_id,
                &manifest.network_id,
                &manifest.chain_id,
                &key,
            );
        };
        sign(&mut initial);
        let mut newer = initial.clone();
        newer
            .revoke(crate::RevocationRecord {
                serial: "retired-validator".into(),
                revoked_at: 1,
                effective_at_height: 1,
                reason: "retired".into(),
            })
            .unwrap();
        sign(&mut newer);
        let verified = |revocations| {
            verify_snapshot(
                &manifest,
                network::ChainSnapshot {
                    manifest: manifest.clone(),
                    revocations,
                    blocks: vec![manifest.expected_genesis()],
                },
            )
            .unwrap()
        };
        let previous = verified(initial);
        let updated = verified(newer);
        let profile = std::env::temp_dir().join(format!(
            "creamchain-wallet-checkpoint-{}-{}",
            std::process::id(),
            manifest.trusted_ca_public_key
        ));
        previous.save_checkpoint(&profile).unwrap();
        updated.save_checkpoint(&profile).unwrap();
        assert!(
            previous
                .save_checkpoint(&profile)
                .unwrap_err()
                .contains("conflicts with the saved list")
        );
        let path = profile.join("devnet-checkpoint.json");
        let saved = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"invalid checkpoint").unwrap();
        assert!(
            updated
                .save_checkpoint(&profile)
                .unwrap_err()
                .contains("Invalid checkpoint")
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"invalid checkpoint");
        std::fs::write(&path, saved).unwrap();
        updated.save_checkpoint(&profile).unwrap();
        std::fs::remove_dir_all(profile).unwrap();
        assert!(updated.check_update_from(&previous).is_ok());
        assert!(updated.check_update_from(&updated).is_ok());
        assert!(
            previous
                .check_update_from(&updated)
                .unwrap_err()
                .contains("revocation list")
        );
    }

    #[test]
    fn verifies_snapshot_using_local_manifest() {
        let key = generate_signing_key().unwrap();
        let manifest = NetworkManifest::new("test-ca", verifying_key_to_hex(&key.verifying_key()));
        let mut revocations = RevocationList::new();
        revocations.sign(
            &manifest.trusted_ca_id,
            &manifest.network_id,
            &manifest.chain_id,
            &key,
        );
        let genesis = manifest.expected_genesis();
        let snapshot = |reported_manifest, revocations, block: Block| network::ChainSnapshot {
            manifest: reported_manifest,
            revocations,
            blocks: vec![block],
        };
        assert!(
            verify_snapshot(
                &manifest,
                snapshot(manifest.clone(), revocations.clone(), genesis.clone())
            )
            .is_ok()
        );

        let mut foreign = manifest.clone();
        foreign.trusted_ca_id = "foreign-ca".into();
        assert!(
            verify_snapshot(
                &manifest,
                snapshot(foreign, revocations.clone(), genesis.clone())
            )
            .unwrap_err()
            .to_string()
            .contains("does not match the trusted devnet manifest")
        );

        let mut invalid_revocations = revocations.clone();
        invalid_revocations.sequence += 1;
        assert!(
            verify_snapshot(
                &manifest,
                snapshot(manifest.clone(), invalid_revocations, genesis)
            )
            .unwrap_err()
            .to_string()
            .contains("invalid revocation list signature")
        );

        let mut other = manifest.clone();
        other.genesis_timestamp += 1;
        assert!(
            verify_snapshot(
                &manifest,
                snapshot(manifest.clone(), revocations, other.expected_genesis())
            )
            .unwrap_err()
            .to_string()
            .contains("genesis does not match network manifest")
        );
    }
}
