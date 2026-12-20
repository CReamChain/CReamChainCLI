use crate::auth::{NodeCertificate, NodeIdentity, NodeRole, can_sign_blocks};
use crate::commands::CommandError;
use crate::limits::{self, MAX_BLOCKS_PER_CHAIN_PAGE, MAX_CHAIN_BLOCKS};
use crate::model::{Block, Transaction};
use crate::storage::{self, NodeState};
use crate::tls;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_JSON_LINE_BYTES: usize = 1024 * 1024;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_WORKERS: usize = 8;
const CLIENT_QUEUE_CAPACITY: usize = 32;
const MAX_ACTIVE_CLIENTS: usize = CLIENT_WORKERS + CLIENT_QUEUE_CAPACITY;
const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
const CONNECTIONS_PER_WINDOW: u32 = 60;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_CLEANUP_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetRequest {
    Ping,
    Status,
    GetChain {
        start: usize,
        limit: usize,
    },
    SubmitTx {
        tx: Transaction,
    },
    PushBlock {
        block: Box<Block>,
        proposer_role: NodeRole,
        proposer_cert: NodeCertificate,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetResponse {
    Pong,
    Status {
        node_id: String,
        role: String,
        height: u64,
        tip_hash: String,
        mempool: usize,
        peers: usize,
    },
    Chain {
        manifest: Box<crate::manifest::NetworkManifest>,
        revocations: crate::auth::RevocationList,
        chain_height: u64,
        tip_hash: String,
        start: usize,
        blocks: Vec<Block>,
        next_start: Option<usize>,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Clone)]
pub enum PeerTransport {
    MutualTls(Arc<rustls::ClientConfig>),
    #[cfg(test)]
    Plaintext,
}

pub(crate) fn tls_server_name(
    addr: &str,
    expected_name: Option<&str>,
) -> Result<ServerName<'static>, CommandError> {
    let host = expected_name
        .or_else(|| {
            addr.rsplit_once(':').map(|(host, _)| {
                host.strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .unwrap_or(host)
            })
        })
        .ok_or_else(|| CommandError::InvalidInput(format!("missing host or port: {addr}")))?;
    ServerName::try_from(host.to_owned())
        .map_err(|_| CommandError::InvalidInput(format!("invalid TLS server name: {host}")))
}

pub fn send_request(
    addr: &str,
    req: &NetRequest,
    transport: &PeerTransport,
    expected_name: Option<&str>,
) -> Result<NetResponse, CommandError> {
    let line = serialize_json_line(req, "request")?;
    let connect = || {
        TcpStream::connect(addr)
            .map_err(|e| CommandError::InvalidInput(format!("connect {addr}: {e}")))
    };
    let mut stream: Box<dyn tls::Transport> = match transport {
        PeerTransport::MutualTls(config) => {
            let name = tls_server_name(addr, expected_name)?;
            let socket = connect()?;
            Box::new(
                tls::client_stream(
                    socket,
                    Arc::clone(config),
                    name,
                    Instant::now() + NETWORK_TIMEOUT,
                )
                .map_err(|e| {
                    CommandError::InvalidInput(format!("TLS handshake with {addr}: {e}"))
                })?,
            )
        }
        #[cfg(test)]
        PeerTransport::Plaintext => Box::new(tls::plaintext(connect()?)),
    };
    write_bounded(stream.as_mut(), &line, Instant::now() + NETWORK_TIMEOUT)
        .map_err(|e| CommandError::InvalidInput(format!("write {addr}: {e}")))?;
    let mut resp_line = String::new();
    read_bounded_line(
        stream.as_mut(),
        &mut resp_line,
        Instant::now() + NETWORK_TIMEOUT,
    )
    .map_err(|e| CommandError::InvalidInput(format!("read {addr}: {e}")))?;
    let resp: NetResponse = serde_json::from_str(resp_line.trim())
        .map_err(|e| CommandError::InvalidInput(format!("invalid response from {addr}: {e}")))?;
    Ok(resp)
}

struct BoundedJsonBuffer {
    bytes: Vec<u8>,
}

impl Write for BoundedJsonBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > MAX_JSON_LINE_BYTES - 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "JSON line exceeds configured limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_json_line<T: Serialize>(value: &T, kind: &str) -> Result<Vec<u8>, CommandError> {
    let mut buffer = BoundedJsonBuffer {
        bytes: Vec::with_capacity(MAX_JSON_LINE_BYTES.min(4096)),
    };
    serde_json::to_writer(&mut buffer, value)
        .map_err(|error| CommandError::InvalidInput(format!("serialize {kind}: {error}")))?;
    buffer.bytes.push(b'\n');
    Ok(buffer.bytes)
}

pub(crate) fn write_bounded(
    stream: &mut dyn tls::Transport,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "response write deadline exceeded",
            ));
        }
        tls::set_deadline(stream, deadline)?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write response",
                ));
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "response write deadline exceeded",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }
    tls::set_deadline(stream, deadline)?;
    stream.flush()?;
    if Instant::now() > deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "response write deadline exceeded",
        ));
    }
    Ok(())
}

fn serialize_response(resp: &NetResponse) -> Result<Vec<u8>, CommandError> {
    serialize_json_line(resp, "response")
}

fn read_bounded_line(
    stream: &mut dyn tls::Transport,
    line: &mut String,
    deadline: Instant,
) -> std::io::Result<usize> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request read deadline exceeded",
            ));
        }
        tls::set_deadline(stream, deadline)?;
        let read = stream.read(&mut buffer)?;
        if read == 0 && data.is_empty() {
            return Ok(0);
        }
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unterminated JSON line",
            ));
        }
        let newline = buffer[..read].iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(read, |index| index + 1);
        if data.len() + take > MAX_JSON_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "JSON line exceeds configured limit",
            ));
        }
        data.extend_from_slice(&buffer[..take]);
        if newline.is_some() {
            let decoded = std::str::from_utf8(&data)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            line.push_str(decoded);
            return Ok(data.len());
        }
    }
}

fn chain_page(
    state: &NodeState,
    start: usize,
    requested_limit: usize,
) -> Result<(Vec<Block>, Option<usize>), CommandError> {
    if requested_limit == 0 || requested_limit > MAX_BLOCKS_PER_CHAIN_PAGE {
        return Err(CommandError::InvalidInput(
            "invalid chain page limit".into(),
        ));
    }
    let Some(tip) = state.chain.last().filter(|_| start < state.chain.len()) else {
        return Err(CommandError::InvalidInput(
            "chain page start is out of range".into(),
        ));
    };
    let empty_page = NetResponse::Chain {
        manifest: Box::new(state.manifest.clone()),
        revocations: state.revocations.clone(),
        chain_height: tip.header.index,
        tip_hash: tip.hash.clone(),
        start,
        blocks: Vec::new(),
        next_start: Some(MAX_CHAIN_BLOCKS),
    };
    let mut bytes = serialize_response(&empty_page)?.len();
    let mut blocks = Vec::new();
    for block in state.chain[start..].iter().take(requested_limit) {
        bytes += limits::block_size(block).map_err(CommandError::InvalidInput)?
            + usize::from(!blocks.is_empty());
        if bytes > MAX_JSON_LINE_BYTES {
            break;
        }
        blocks.push(block.clone());
    }
    if blocks.is_empty() {
        return Err(CommandError::InvalidInput(
            "block and chain metadata exceed the page byte limit".into(),
        ));
    }
    let end = start + blocks.len();
    let next_start = (end < state.chain.len()).then_some(end);
    Ok((blocks, next_start))
}

pub(crate) fn chain_extends(local: &[Block], remote: &[Block]) -> bool {
    remote.len() >= local.len()
        && local
            .iter()
            .zip(remote)
            .all(|(local_block, remote_block)| local_block.hash == remote_block.hash)
}

#[derive(Debug)]
struct ConnectionRateLimiter {
    clients: HashMap<IpAddr, (u32, std::time::Instant)>,
    last_cleanup: std::time::Instant,
}

impl ConnectionRateLimiter {
    fn new() -> Self {
        Self {
            clients: HashMap::new(),
            last_cleanup: std::time::Instant::now(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: std::time::Instant) -> bool {
        if now.saturating_duration_since(self.last_cleanup) >= RATE_LIMIT_CLEANUP_INTERVAL {
            self.clients.retain(|_, (_, window_start)| {
                now.saturating_duration_since(*window_start) < RATE_LIMIT_WINDOW
            });
            self.last_cleanup = now;
        }
        if !self.clients.contains_key(&ip) {
            if self.clients.len() >= MAX_RATE_LIMIT_ENTRIES {
                return false;
            }
            self.clients.insert(ip, (0, now));
        }
        let entry = self.clients.get_mut(&ip).expect("entry exists");
        if now.duration_since(entry.1) >= RATE_LIMIT_WINDOW {
            *entry = (0, now);
        }
        if entry.0 >= CONNECTIONS_PER_WINDOW {
            return false;
        }
        entry.0 += 1;
        true
    }
}

#[derive(Clone)]
enum Service {
    Node(PathBuf),
    Ca(Arc<[u8]>),
    HttpStatus(PathBuf, bool),
}

type ClientJob = (
    Service,
    TcpStream,
    Option<Arc<rustls::ServerConfig>>,
    SyncSender<()>,
);

fn client_worker(receiver: Arc<Mutex<Receiver<ClientJob>>>) {
    loop {
        let job = {
            let receiver = match receiver.lock() {
                Ok(receiver) => receiver,
                Err(_) => return,
            };
            receiver.recv()
        };
        match job {
            Ok((service, stream, config, slot_returner)) => {
                let result = match service {
                    Service::Node(data_dir) => handle_client_transport(&data_dir, stream, config),
                    Service::HttpStatus(data_dir, accept_transfers) => {
                        crate::https_status::handle_client(
                            &data_dir,
                            stream,
                            config.expect("HTTPS TLS config"),
                            Instant::now() + NETWORK_TIMEOUT,
                            accept_transfers,
                        )
                    }
                    Service::Ca(response) => handle_ca_client(
                        stream,
                        config.expect("CA TLS config"),
                        &response,
                        Instant::now() + NETWORK_TIMEOUT,
                    ),
                };
                if let Err(error) = result {
                    eprintln!("connection error: {error}");
                }
                let _ = slot_returner.try_send(());
            }
            Err(_) => return,
        }
    }
}

fn spawn_client_workers(receiver: Receiver<ClientJob>) {
    let receiver = Arc::new(Mutex::new(receiver));
    for _ in 0..CLIENT_WORKERS {
        let receiver = Arc::clone(&receiver);
        thread::spawn(move || client_worker(receiver));
    }
}

pub fn serve(
    data_dir: &Path,
    listen: &str,
    config: Arc<rustls::ServerConfig>,
) -> Result<String, CommandError> {
    serve_service(Service::Node(data_dir.to_path_buf()), listen, config)
}

pub(crate) fn serve_https_status(
    data_dir: &Path,
    listen: &str,
    config: Arc<rustls::ServerConfig>,
    accept_transfers: bool,
) -> Result<String, CommandError> {
    serve_service(
        Service::HttpStatus(data_dir.to_path_buf(), accept_transfers),
        listen,
        config,
    )
}

fn serve_service(
    service: Service,
    listen: &str,
    config: Arc<rustls::ServerConfig>,
) -> Result<String, CommandError> {
    let listener = TcpListener::bind(listen)
        .map_err(|e| CommandError::InvalidInput(format!("bind {listen}: {e}")))?;
    let (sender, receiver) = mpsc::sync_channel(CLIENT_QUEUE_CAPACITY);
    let (slots, available_slots) = mpsc::sync_channel(MAX_ACTIVE_CLIENTS);
    let mut rate_limiter = ConnectionRateLimiter::new();
    for _ in 0..MAX_ACTIVE_CLIENTS {
        slots
            .send(())
            .map_err(|error| CommandError::InvalidInput(error.to_string()))?;
    }
    spawn_client_workers(receiver);
    let name = match &service {
        Service::Node(_) => "mTLS node",
        Service::Ca(_) => "mTLS CA service",
        Service::HttpStatus(..) => "HTTPS Wallet API",
    };
    println!("CReamChain {name} listening on {listen}");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let ip = match stream.peer_addr() {
                    Ok(address) => address.ip(),
                    Err(error) => {
                        eprintln!("peer address error: {error}");
                        continue;
                    }
                };
                if available_slots.try_recv().is_err() {
                    eprintln!("active client limit reached; connection dropped");
                    continue;
                }
                if !rate_limiter.allow(ip, std::time::Instant::now()) {
                    let _ = slots.try_send(());
                    eprintln!("connection rate limit exceeded for {ip}");
                    continue;
                }
                let slot_returner = slots.clone();
                if let Err(error) = sender.send((
                    service.clone(),
                    stream,
                    Some(Arc::clone(&config)),
                    slot_returner,
                )) {
                    let _ = slots.try_send(());
                    eprintln!("connection queue error: {error}");
                    break;
                }
            }
            Err(error) => eprintln!("accept error: {error}"),
        }
    }
    Ok("server stopped".to_string())
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum CaRequest {
    GetRevocations,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum CaResponse {
    Revocations {
        revocations: crate::auth::RevocationList,
    },
}

pub(crate) fn serve_ca(
    listen: &str,
    config: Arc<rustls::ServerConfig>,
    revocations: crate::auth::RevocationList,
) -> Result<String, CommandError> {
    let response = serialize_json_line(&CaResponse::Revocations { revocations }, "CA response")?;
    serve_service(Service::Ca(response.into()), listen, config)
}

fn handle_ca_client(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    response: &[u8],
    deadline: Instant,
) -> Result<(), CommandError> {
    let mut stream = tls::server_stream(socket, config, deadline)
        .map_err(|e| CommandError::InvalidInput(format!("CA TLS handshake: {e}")))?;
    let mut line = String::new();
    read_bounded_line(&mut stream, &mut line, deadline)
        .map_err(|e| CommandError::InvalidInput(format!("read CA request: {e}")))?;
    match serde_json::from_str::<CaRequest>(&line) {
        Ok(CaRequest::GetRevocations) => write_bounded(&mut stream, response, deadline)
            .map_err(|e| CommandError::InvalidInput(format!("write CA response: {e}"))),
        Err(_) => Err(CommandError::InvalidInput("invalid CA request".into())),
    }
}

pub(crate) fn fetch_revocations(
    addr: &str,
    config: Arc<rustls::ClientConfig>,
    expected_name: Option<&str>,
) -> Result<crate::auth::RevocationList, CommandError> {
    let name = tls_server_name(addr, expected_name)?;
    let deadline = Instant::now() + NETWORK_TIMEOUT;
    let addresses = addr
        .to_socket_addrs()
        .map_err(|e| CommandError::InvalidInput(format!("resolve CA {addr}: {e}")))?;
    let mut last_error = None;
    let mut connected = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, remaining) {
            Ok(socket) => {
                connected = Some(socket);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let socket = connected.ok_or_else(|| {
        CommandError::InvalidInput(format!(
            "connect CA {addr}: {}",
            last_error.map_or_else(|| "no address before deadline".into(), |e| e.to_string())
        ))
    })?;
    let mut stream = tls::client_stream(socket, config, name, deadline)
        .map_err(|e| CommandError::InvalidInput(format!("CA TLS handshake with {addr}: {e}")))?;
    let request = serialize_json_line(&CaRequest::GetRevocations, "CA request")?;
    write_bounded(&mut stream, &request, deadline)
        .map_err(|e| CommandError::InvalidInput(format!("write CA request: {e}")))?;
    let mut line = String::new();
    read_bounded_line(&mut stream, &mut line, deadline)
        .map_err(|e| CommandError::InvalidInput(format!("read CA response: {e}")))?;
    let CaResponse::Revocations { revocations } = serde_json::from_str(&line)
        .map_err(|e| CommandError::InvalidInput(format!("invalid CA response: {e}")))?;
    Ok(revocations)
}

#[cfg(test)]
fn handle_client(data_dir: &Path, stream: TcpStream) -> Result<(), CommandError> {
    handle_client_transport(data_dir, stream, None)
}

fn handle_client_transport(
    data_dir: &Path,
    stream: TcpStream,
    config: Option<Arc<rustls::ServerConfig>>,
) -> Result<(), CommandError> {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    let mut stream: Box<dyn tls::Transport> = match config {
        Some(config) => Box::new(
            tls::server_stream(stream, config, Instant::now() + NETWORK_TIMEOUT).map_err(|e| {
                CommandError::InvalidInput(format!("TLS handshake with {peer}: {e}"))
            })?,
        ),
        #[cfg(test)]
        None => Box::new(tls::plaintext(stream)),
        #[cfg(not(test))]
        None => {
            return Err(CommandError::InvalidInput(
                "missing server TLS configuration".into(),
            ));
        }
    };
    let mut line = String::new();
    let n = read_bounded_line(stream.as_mut(), &mut line, Instant::now() + NETWORK_TIMEOUT)
        .map_err(|e| CommandError::InvalidInput(e.to_string()))?;
    if n == 0 {
        return Ok(());
    }
    let req: NetRequest = serde_json::from_str(line.trim())
        .map_err(|e| CommandError::InvalidInput(format!("invalid request: {e}")))?;
    let resp = handle_request(data_dir, req);
    let out = serialize_response(&resp)?;
    write_bounded(stream.as_mut(), &out, Instant::now() + NETWORK_TIMEOUT)
        .map_err(|e| CommandError::InvalidInput(format!("write {peer}: {e}")))?;
    Ok(())
}

pub(crate) fn node_status(data_dir: &Path) -> NetResponse {
    match storage::load_state(data_dir) {
        Ok(state) => {
            let tip = state.chain.last().expect("validated chain is non-empty");
            NetResponse::Status {
                node_id: state.node.node_id,
                role: format!("{:?}", state.node.role),
                height: tip.header.index,
                tip_hash: tip.hash.clone(),
                mempool: state.mempool.len(),
                peers: state.peers.len(),
            }
        }
        Err(error) => NetResponse::Error {
            message: error.to_string(),
        },
    }
}

fn chain_response(
    data_dir: &Path,
    start: usize,
    limit: usize,
) -> Result<NetResponse, CommandError> {
    let state = storage::load_state(data_dir)?;
    chain_response_from_state(state, start, limit)
}

pub(crate) fn chain_response_from_state(
    state: NodeState,
    start: usize,
    limit: usize,
) -> Result<NetResponse, CommandError> {
    let (blocks, next_start) = chain_page(&state, start, limit)?;
    let tip = state.chain.last().expect("validated chain is non-empty");
    Ok(NetResponse::Chain {
        manifest: Box::new(state.manifest),
        revocations: state.revocations,
        chain_height: tip.header.index,
        tip_hash: tip.hash.clone(),
        start,
        blocks,
        next_start,
    })
}

fn handle_request(data_dir: &Path, req: NetRequest) -> NetResponse {
    match req {
        NetRequest::Ping => NetResponse::Pong,
        NetRequest::Status => node_status(data_dir),
        NetRequest::GetChain { start, limit } => chain_response(data_dir, start, limit)
            .unwrap_or_else(|error| NetResponse::Error {
                message: error.to_string(),
            }),
        NetRequest::SubmitTx { tx } => match submit_tx_internal(data_dir, tx) {
            Ok(msg) => NetResponse::Ok { message: msg },
            Err(e) => NetResponse::Error {
                message: e.to_string(),
            },
        },
        NetRequest::PushBlock {
            block,
            proposer_role,
            proposer_cert,
        } => match push_block_internal(data_dir, *block, proposer_role, proposer_cert) {
            Ok(msg) => NetResponse::Ok { message: msg },
            Err(e) => NetResponse::Error {
                message: e.to_string(),
            },
        },
    }
}

fn current_unix_time() -> Result<u64, CommandError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| CommandError::InvalidInput(format!("system clock is before Unix epoch: {e}")))?
        .as_secs())
}

pub(crate) enum Submission {
    Accepted(usize),
    Pending,
    Conflict,
    Unavailable,
}

pub(crate) fn wallet_validator(state: &storage::NodeState) -> bool {
    state.node.role == NodeRole::AuthorizedValidator && state.manifest.allocations.is_some()
}

fn submit_tx_internal(data_dir: &Path, tx: Transaction) -> Result<String, CommandError> {
    let id = tx.id.clone();
    match admit_transaction(data_dir, tx, false)? {
        Submission::Accepted(count) => {
            Ok(format!("Transaction '{id}' accepted (mempool: {count})"))
        }
        Submission::Pending => Ok(format!(
            "Transaction '{id}' already in mempool (idempotent)"
        )),
        Submission::Conflict => Err(CommandError::InvalidInput(format!(
            "transaction id '{id}' already exists with different contents"
        ))),
        Submission::Unavailable => {
            unreachable!("peer submission does not require a Wallet validator")
        }
    }
}

pub(crate) fn admit_transaction(
    data_dir: &Path,
    tx: Transaction,
    require_wallet_validator: bool,
) -> Result<Submission, CommandError> {
    if tx.id.trim().is_empty() || tx.from.trim().is_empty() || tx.to.trim().is_empty() {
        return Err(CommandError::InvalidInput(
            "id/from/to must not be empty".into(),
        ));
    }
    storage::validate_mempool_limits(std::slice::from_ref(&tx))
        .map_err(CommandError::InvalidInput)?;
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    if require_wallet_validator && !wallet_validator(&state) {
        return Ok(Submission::Unavailable);
    }
    if let Some(existing) = state.mempool.iter().find(|existing| existing.id == tx.id) {
        return Ok(if existing == &tx {
            Submission::Pending
        } else {
            Submission::Conflict
        });
    }
    state.validate_pending_addition(&tx)?;
    storage::validate_mempool_addition(&state.mempool, &tx).map_err(CommandError::InvalidInput)?;
    state.mempool.push(tx);
    storage::save_state_unlocked(data_dir, &state)?;
    Ok(Submission::Accepted(state.mempool.len()))
}

fn push_block_internal(
    data_dir: &Path,
    block: Block,
    proposer_role: NodeRole,
    proposer_cert: NodeCertificate,
) -> Result<String, CommandError> {
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    let mut chain = state.blockchain()?;
    let height = block.header.index;
    limits::block_size(&block).map_err(CommandError::InvalidInput)?;

    if chain.tip().hash == block.hash {
        return Ok(format!("Block {} already present (tip)", height));
    }
    if height <= chain.height() {
        return Ok(format!(
            "Block {} ignored (local height {})",
            height,
            chain.height()
        ));
    }
    if block.header.index != chain.tip().header.index + 1 {
        return Err(CommandError::InvalidInput(format!(
            "can only accept next block (local height {}, got {})",
            chain.height(),
            block.header.index
        )));
    }

    if block.proposer_role != proposer_role
        || block.proposer_certificate.as_ref() != Some(&proposer_cert)
    {
        return Err(CommandError::InvalidInput(
            "request proposer metadata does not match block metadata".into(),
        ));
    }

    // Verify proposer cert + role against local trusted CA and revocations.
    let admission_time = current_unix_time()?;
    let proposer = NodeIdentity {
        node_id: block.header.proposer_node_id.clone(),
        role: proposer_role,
        public_key: Some(proposer_cert.node_public_key.clone()),
        certificate: Some(proposer_cert),
    };
    can_sign_blocks(
        &proposer,
        &state.manifest.trusted_ca_id,
        &state.manifest.trusted_ca_public_key,
        &state.manifest.network_id,
        &state.manifest.chain_id,
        &state.revocations,
        crate::auth::BlockAuthorizationContext {
            now: admission_time,
            height: block.header.index,
        },
    )
    .map_err(|e| CommandError::InvalidInput(format!("proposer not authorized: {e}")))?;

    // Append performs structural checks + signature verification + proposer/cert consistency.
    chain.append_block(block.clone(), &proposer, &state.revocations, admission_time)?;
    state.replace_chain(chain);

    let ids: std::collections::BTreeSet<String> =
        block.transactions.iter().map(|t| t.id.clone()).collect();
    state.mempool.retain(|t| !ids.contains(&t.id));
    storage::save_state_unlocked(data_dir, &state)?;
    drop(_lock);
    Ok(format!(
        "Block {} accepted. New height: {}",
        height,
        state.chain.len().saturating_sub(1)
    ))
}

pub fn cmd_peer_add(data_dir: &Path, addr: String) -> Result<String, CommandError> {
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    if !state.peers.iter().any(|p| p == &addr) {
        state.peers.push(addr.clone());
        storage::save_state_unlocked(data_dir, &state)?;
    }
    drop(_lock);
    Ok(format!("Peer added: {addr}"))
}

pub fn cmd_peers_list(data_dir: &Path) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    if state.peers.is_empty() {
        return Ok("No peers configured.".into());
    }
    Ok(state
        .peers
        .iter()
        .enumerate()
        .map(|(i, p)| format!("{}. {}", i + 1, p))
        .collect::<Vec<_>>()
        .join("\n"))
}

pub(crate) struct ChainSnapshot {
    pub manifest: crate::NetworkManifest,
    pub revocations: crate::RevocationList,
    pub blocks: Vec<Block>,
}

pub(crate) fn collect_chain_pages(
    mut fetch: impl FnMut(usize) -> Result<NetResponse, CommandError>,
) -> Result<ChainSnapshot, CommandError> {
    let mut start = 0usize;
    let mut manifest = None;
    let mut revocations = None;
    let mut chain_height = None;
    let mut tip_hash = None;
    let mut blocks = Vec::new();
    let mut chain_bytes = 2;
    loop {
        let response = fetch(start)?;
        let NetResponse::Chain {
            manifest: page_manifest,
            revocations: page_revocations,
            chain_height: page_chain_height,
            tip_hash: page_tip_hash,
            start: page_start,
            blocks: page_blocks,
            next_start,
        } = response
        else {
            return Err(CommandError::InvalidInput(
                "unexpected chain response".into(),
            ));
        };
        if page_start != start || page_blocks.is_empty() {
            return Err(CommandError::InvalidInput(
                "peer returned an invalid chain page".into(),
            ));
        }
        if let Some(expected_manifest) = &manifest {
            if expected_manifest != &page_manifest
                || revocations.as_ref() != Some(&page_revocations)
                || chain_height != Some(page_chain_height)
                || tip_hash.as_ref() != Some(&page_tip_hash)
            {
                return Err(CommandError::InvalidInput(
                    "peer network state changed during chain pagination".into(),
                ));
            }
        } else {
            manifest = Some(page_manifest);
            revocations = Some(page_revocations);
            chain_height = Some(page_chain_height);
            tip_hash = Some(page_tip_hash);
        }
        let page_len = page_blocks.len();
        if page_len > MAX_BLOCKS_PER_CHAIN_PAGE
            || blocks.len().saturating_add(page_len) > MAX_CHAIN_BLOCKS
        {
            return Err(CommandError::InvalidInput(
                "peer chain exceeds configured block limit".into(),
            ));
        }
        if page_chain_height >= MAX_CHAIN_BLOCKS as u64 {
            return Err(CommandError::InvalidInput(
                "peer chain exceeds configured block limit".into(),
            ));
        }
        for block in page_blocks {
            chain_bytes += limits::block_size(&block).map_err(CommandError::InvalidInput)?
                + usize::from(!blocks.is_empty());
            if chain_bytes > limits::MAX_CHAIN_BYTES {
                return Err(CommandError::InvalidInput(
                    "peer chain exceeds configured byte limit".into(),
                ));
            }
            blocks.push(block);
        }
        let expected_len = page_chain_height as usize + 1;
        match next_start {
            Some(next) if next == blocks.len() && next < expected_len => start = next,
            None if blocks.len() == expected_len
                && blocks.last().map(|block| &block.hash) == tip_hash.as_ref() =>
            {
                break;
            }
            _ => {
                return Err(CommandError::InvalidInput(
                    "peer returned a discontinuous or incomplete chain".into(),
                ));
            }
        }
    }
    let manifest =
        manifest.ok_or_else(|| CommandError::InvalidInput("peer returned no chain".into()))?;
    let revocations = revocations
        .ok_or_else(|| CommandError::InvalidInput("peer returned no revocation state".into()))?;
    Ok(ChainSnapshot {
        manifest: *manifest,
        revocations,
        blocks,
    })
}

pub fn cmd_sync(
    data_dir: &Path,
    peer: &str,
    transport: &PeerTransport,
    expected_name: Option<&str>,
) -> Result<String, CommandError> {
    let ChainSnapshot {
        manifest,
        revocations,
        blocks,
    } = collect_chain_pages(|start| {
        send_request(
            peer,
            &NetRequest::GetChain {
                start,
                limit: MAX_BLOCKS_PER_CHAIN_PAGE,
            },
            transport,
            expected_name,
        )
    })?;
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    if state.manifest != manifest {
        return Err(CommandError::InvalidInput(
            "peer network manifest mismatch".into(),
        ));
    }
    revocations
        .verify(
            &manifest.trusted_ca_id,
            &manifest.trusted_ca_public_key,
            &manifest.network_id,
            &manifest.chain_id,
        )
        .map_err(CommandError::InvalidInput)?;
    let local = state.blockchain()?;
    if !revocations.is_successor_of(&state.revocations) {
        return Err(CommandError::InvalidInput(
            "peer revocation list omits or changes an existing revocation".into(),
        ));
    }
    let remote = crate::chain::Blockchain::from_manifest(&manifest, blocks)?;
    remote.validate_authorized(&revocations)?;
    if remote.height() <= local.height() {
        if remote.height() == local.height() && !chain_extends(local.blocks(), remote.blocks()) {
            return Err(CommandError::InvalidInput(
                "peer chain diverges at local height; refusing implicit reorganization".into(),
            ));
        }
        local.validate_authorized(&revocations)?;
        let revocations_changed = state.revocations != revocations;
        if revocations_changed {
            state.revocations = revocations;
            storage::save_state_unlocked(data_dir, &state)?;
        }
        return Ok(format!(
            "Local chain is up to date (height {}); revocations {}.",
            local.height(),
            if revocations_changed {
                "updated"
            } else {
                "unchanged"
            }
        ));
    }
    if !chain_extends(local.blocks(), remote.blocks()) {
        return Err(CommandError::InvalidInput(
            "peer chain does not extend local history; refusing implicit reorganization".into(),
        ));
    }
    let new_height = remote.height();
    state.revocations = revocations;
    state.replace_chain(remote);
    // clear mempool txs included remotely
    let included: std::collections::BTreeSet<String> = state
        .chain
        .iter()
        .flat_map(|b| b.transactions.iter().map(|t| t.id.clone()))
        .collect();
    state.mempool.retain(|t| !included.contains(&t.id));
    storage::save_state_unlocked(data_dir, &state)?;
    drop(_lock);
    Ok(format!("Synced from {peer}. New height: {new_height}"))
}

pub fn cmd_broadcast_tx(
    data_dir: &Path,
    tx: Transaction,
    transport: &PeerTransport,
) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    let mut ok = 0usize;
    let mut errs = Vec::new();
    for peer in &state.peers {
        match send_request(
            peer,
            &NetRequest::SubmitTx { tx: tx.clone() },
            transport,
            None,
        ) {
            Ok(NetResponse::Ok { .. }) => ok += 1,
            Ok(NetResponse::Error { message }) => errs.push(format!("{peer}: {message}")),
            Ok(other) => errs.push(format!("{peer}: unexpected {other:?}")),
            Err(e) => errs.push(format!("{peer}: {e}")),
        }
    }
    Ok(format!(
        "Broadcast tx '{}': ok={ok}, errors={}",
        tx.id,
        errs.len()
    ))
}

pub fn cmd_broadcast_block(
    data_dir: &Path,
    block: Block,
    transport: &PeerTransport,
) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    let cert = state.node.certificate.clone().ok_or_else(|| {
        CommandError::InvalidInput("local node has no certificate to broadcast block".into())
    })?;
    let mut ok = 0usize;
    let mut errs = Vec::new();
    for peer in &state.peers {
        match send_request(
            peer,
            &NetRequest::PushBlock {
                block: Box::new(block.clone()),
                proposer_role: state.node.role,
                proposer_cert: cert.clone(),
            },
            transport,
            None,
        ) {
            Ok(NetResponse::Ok { .. }) => ok += 1,
            Ok(NetResponse::Error { message }) => errs.push(format!("{peer}: {message}")),
            Ok(other) => errs.push(format!("{peer}: unexpected {other:?}")),
            Err(e) => errs.push(format!("{peer}: {e}")),
        }
    }
    Ok(format!(
        "Broadcast block {}: ok={ok}, errors={}",
        block.header.index,
        errs.len()
    ))
}

#[cfg(test)]
#[path = "network/mtls_tests.rs"]
mod mtls_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NodeRole;
    use crate::commands::{self, InitArgs, SubmitTxArgs};
    use crate::crypto::{generate_signing_key, signing_key_to_hex};
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("creamchain_net_{name}_{nanos}"))
    }

    pub(super) fn seed_shared_ca(dir_a: &Path, dir_b: &Path) {
        let ca = generate_signing_key().unwrap();
        let hex = signing_key_to_hex(&ca);
        fs::create_dir_all(dir_a).unwrap();
        fs::create_dir_all(dir_b).unwrap();
        fs::write(dir_a.join(crate::storage::CA_KEY_FILE_NAME), &hex).unwrap();
        fs::write(dir_b.join(crate::storage::CA_KEY_FILE_NAME), &hex).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                dir_a.join(crate::storage::CA_KEY_FILE_NAME),
                dir_b.join(crate::storage::CA_KEY_FILE_NAME),
            ] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
    }

    pub(super) fn init_validator(dir: &Path, node_id: &str, serial: &str) {
        init_validator_on_network(dir, node_id, serial, "creamchain-local", "creamchain-main");
    }

    fn init_validator_on_network(
        dir: &Path,
        node_id: &str,
        serial: &str,
        network_id: &str,
        chain_id: &str,
    ) {
        commands::cmd_init(dir, validator_args(node_id, serial, network_id, chain_id)).unwrap();
    }

    pub(super) fn validator_args(
        node_id: &str,
        serial: &str,
        network_id: &str,
        chain_id: &str,
    ) -> InitArgs {
        InitArgs {
            trusted_ca_id: "local-ca".into(),
            trusted_ca_public_key: None,
            trusted_ca_public_key_file: None,
            node_certificate_file: None,
            revocation_list_file: None,
            provision_local_ca: true,
            node_id: node_id.into(),
            role: NodeRole::AuthorizedValidator,
            cert_serial: serial.into(),
            cert_not_before: 0,
            cert_not_after: u64::MAX,
            timestamp: 100,
            network_id: network_id.into(),
            chain_id: chain_id.into(),
        }
    }

    #[test]
    fn rate_limiter_allows_configured_burst_then_denies_until_window_reset() {
        let mut limiter = ConnectionRateLimiter::new();
        let ip = "127.0.0.1".parse().unwrap();
        let start = std::time::Instant::now();
        limiter.last_cleanup = start;
        for second in 0..CONNECTIONS_PER_WINDOW {
            assert!(limiter.allow(ip, start + Duration::from_secs(second as u64)));
        }
        assert!(!limiter.allow(ip, start + Duration::from_secs(59)));
        assert!(limiter.allow(ip, start + RATE_LIMIT_WINDOW));
    }

    #[test]
    fn json_line_serializer_rejects_oversized_requests() {
        let request = NetRequest::SubmitTx {
            tx: Transaction::new(
                "oversized",
                "sender",
                "x".repeat(MAX_JSON_LINE_BYTES),
                1,
                1,
                "signature",
            ),
        };
        assert!(serialize_json_line(&request, "request").is_err());
    }

    #[test]
    fn response_serializer_rejects_oversized_chain() {
        let manifest = crate::manifest::NetworkManifest::new("ca", "public-key");
        let mut block =
            crate::manifest::NetworkManifest::new("ca", "public-key").expected_genesis();
        block.transactions = vec![Transaction::new(
            "id",
            "from",
            "to",
            1,
            1,
            "x".repeat(MAX_JSON_LINE_BYTES),
        )];
        let response = NetResponse::Chain {
            manifest: Box::new(manifest),
            revocations: crate::auth::RevocationList::new(),
            chain_height: 0,
            tip_hash: block.hash.clone(),
            start: 0,
            blocks: vec![block],
            next_start: None,
        };
        assert!(serialize_response(&response).is_err());
    }

    #[test]
    fn rate_limiter_bounds_client_table() {
        let mut limiter = ConnectionRateLimiter::new();
        let start = std::time::Instant::now();
        limiter.last_cleanup = start;
        for index in 0..MAX_RATE_LIMIT_ENTRIES {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(index as u32));
            assert!(limiter.allow(ip, start));
        }
        assert!(!limiter.allow("255.255.255.255".parse().unwrap(), start));
        assert_eq!(limiter.clients.len(), MAX_RATE_LIMIT_ENTRIES);
    }

    #[test]
    fn slow_drip_request_hits_absolute_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        let mut server = tls::plaintext(listener.accept().unwrap().0);
        let writer = thread::spawn(move || {
            for _ in 0..20 {
                if client.write_all(b"{").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        let start = Instant::now();
        let error = read_bounded_line(
            &mut server,
            &mut String::new(),
            start + Duration::from_millis(200),
        )
        .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::UnexpectedEof
            ),
            "unexpected error after absolute deadline: {error:?}"
        );
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_millis(500));
        writer.join().unwrap();
    }

    #[test]
    fn write_deadline_rejects_expired_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _client = TcpStream::connect(address).unwrap();
        let mut server = tls::plaintext(listener.accept().unwrap().0);
        let deadline = Instant::now() - Duration::from_millis(1);
        let error = write_bounded(&mut server, b"response", deadline).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn slow_client_does_not_block_other_clients() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let first_client = TcpStream::connect(address).unwrap();
        let first_stream = listener.accept().unwrap().0;
        let mut first_client = first_client;
        first_client.write_all(b"{").unwrap();
        let second_client = TcpStream::connect(address).unwrap();
        let second_stream = listener.accept().unwrap().0;
        let (sender, receiver) = mpsc::sync_channel(CLIENT_QUEUE_CAPACITY);
        let (slots, _available_slots) = mpsc::sync_channel(MAX_ACTIVE_CLIENTS);
        spawn_client_workers(receiver);
        sender
            .send((
                Service::Node(PathBuf::from("unused")),
                first_stream,
                None,
                slots.clone(),
            ))
            .unwrap();
        sender
            .send((
                Service::Node(PathBuf::from("unused")),
                second_stream,
                None,
                slots.clone(),
            ))
            .unwrap();

        let mut second_client = second_client;
        second_client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        second_client.write_all(b"{\"type\":\"ping\"}\n").unwrap();
        let mut response = String::new();
        BufReader::new(second_client.try_clone().unwrap())
            .read_line(&mut response)
            .unwrap();
        assert!(response.contains("pong"));
        drop(second_client);
        first_client.write_all(b"\n").unwrap();
        drop(first_client);
        drop(sender);
    }

    #[test]
    fn push_block_request_does_not_carry_remote_time() {
        let request = NetRequest::PushBlock {
            block: Box::new(crate::manifest::NetworkManifest::new("ca", "pub").expected_genesis()),
            proposer_role: NodeRole::AuthorizedValidator,
            proposer_cert: NodeCertificate {
                version: crate::manifest::MANIFEST_VERSION,
                network_id: crate::manifest::DEFAULT_NETWORK_ID.into(),
                chain_id: crate::manifest::DEFAULT_CHAIN_ID.into(),
                node_id: "node-1".into(),
                role: NodeRole::AuthorizedValidator,
                usage: "block-signing".into(),
                algorithm: "ed25519".into(),
                issuer_ca_id: "ca".into(),
                serial: "serial-1".into(),
                not_before: 0,
                not_after: u64::MAX,
                node_public_key: "pub".into(),
                ca_signature: "signature".into(),
            },
        };
        let encoded = serde_json::to_string(&request).unwrap();
        assert!(!encoded.contains("\\\"now\\\""));
    }

    #[test]
    fn submit_tx_duplicate_id_requires_identical_transaction() {
        let dir = temp_dir("duplicate_tx_id");
        init_validator(&dir, "node-a", "serial-a");
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx-same", "", "bob", 10, 1, "");
        tx.sign(&signer);
        submit_tx_internal(&dir, tx.clone()).unwrap();
        assert!(
            submit_tx_internal(&dir, tx.clone())
                .unwrap()
                .contains("idempotent")
        );

        let mut conflicting = Transaction::new("tx-same", tx.from, "mallory", 10, 1, "");
        conflicting.sign(&signer);
        let error = submit_tx_internal(&dir, conflicting).unwrap_err();
        assert!(error.to_string().contains("different contents"));
        let state = storage::load_state(&dir).unwrap();
        assert_eq!(state.mempool.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_submissions_preserve_all_transactions() {
        let dir = temp_dir("concurrent_submissions");
        init_validator(&dir, "node-a", "serial-a");
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut workers = Vec::new();
        for index in 0..16 {
            let dir = dir.clone();
            let signer = signer.clone();
            workers.push(thread::spawn(move || {
                let mut tx = Transaction::new(
                    format!("tx-{index}"),
                    "",
                    format!("recipient-{index}"),
                    10,
                    index,
                    "",
                );
                tx.sign(&signer);
                submit_tx_internal(&dir, tx).unwrap();
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let state = storage::load_state(&dir).unwrap();
        assert_eq!(state.mempool.len(), 16);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_block_and_transaction_updates_are_preserved() {
        let dir_a = temp_dir("parallel_block_source");
        let dir_b = temp_dir("parallel_block_target");
        seed_shared_ca(&dir_a, &dir_b);
        init_validator(&dir_a, "node-a", "serial-a");
        init_validator(&dir_b, "node-b", "serial-b");
        commands::cmd_propose_block(&dir_a, 150, 0, true, None).unwrap();
        let source = storage::load_state(&dir_a).unwrap();
        let block = source.chain.last().unwrap().clone();
        let certificate = source.node.certificate.unwrap();
        let signer = generate_signing_key().unwrap();
        let mut transaction = Transaction::new("parallel-tx", "", "recipient", 5, 1, "");
        transaction.sign(&signer);
        let barrier = Arc::new(std::sync::Barrier::new(3));

        let submit_dir = dir_b.clone();
        let submit_barrier = Arc::clone(&barrier);
        let submit = thread::spawn(move || {
            submit_barrier.wait();
            submit_tx_internal(&submit_dir, transaction).unwrap();
        });

        let block_dir = dir_b.clone();
        let block_barrier = Arc::clone(&barrier);
        let accept = thread::spawn(move || {
            block_barrier.wait();
            push_block_internal(
                &block_dir,
                block,
                NodeRole::AuthorizedValidator,
                certificate,
            )
            .unwrap();
        });

        barrier.wait();
        submit.join().unwrap();
        accept.join().unwrap();

        let target = storage::load_state(&dir_b).unwrap();
        assert_eq!(target.chain.len(), 2);
        assert_eq!(target.mempool.len(), 1);
        assert_eq!(target.mempool[0].id, "parallel-tx");
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn submit_tx_rejects_invalid_signature() {
        let dir = temp_dir("invalid_tx_signature");
        init_validator(&dir, "node-a", "serial-a");
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx-invalid", "", "bob", 10, 1, "");
        tx.sign(&signer);
        tx.amount += 1;
        let error = submit_tx_internal(&dir, tx).unwrap_err();
        assert!(error.to_string().contains("invalid transaction signature"));
        let state = storage::load_state(&dir).unwrap();
        assert!(state.mempool.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn submit_tx_rejects_oversized_transaction_without_mutation() {
        let dir = temp_dir("oversized_network_tx");
        init_validator(&dir, "node-a", "serial-a");
        let signer = generate_signing_key().unwrap();
        let mut tx = Transaction::new(
            "tx-large",
            "",
            "x".repeat(storage::MAX_TRANSACTION_BYTES),
            1,
            1,
            "",
        );
        tx.sign(&signer);
        let error = submit_tx_internal(&dir, tx).unwrap_err();
        assert!(error.to_string().contains("configured size limit"));
        assert!(storage::load_state(&dir).unwrap().mempool.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn syncs_history_larger_than_one_json_line() {
        let source = temp_dir("paged_source");
        let target = temp_dir("paged_target");
        seed_shared_ca(&source, &target);
        init_validator(&source, "source", "source-cert");
        init_validator(&target, "target", "target-cert");
        let signer = generate_signing_key().unwrap();
        for height in 1..=3 {
            for item in 0..8 {
                let mut tx = Transaction::new(
                    format!("tx-{height}-{item}"),
                    "",
                    "ж".repeat(25_000),
                    1,
                    item,
                    "",
                );
                tx.sign(&signer);
                submit_tx_internal(&source, tx).unwrap();
            }
            commands::cmd_propose_block(&source, 150 + height, 0, false, None).unwrap();
        }
        let expected = storage::load_state(&source).unwrap();
        assert!(limits::chain_size(&expected.chain).unwrap() > MAX_JSON_LINE_BYTES);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let source_for_server = source.clone();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                handle_client(&source_for_server, listener.accept().unwrap().0).unwrap();
            }
        });
        let result = cmd_sync(
            &target,
            &address.to_string(),
            &PeerTransport::Plaintext,
            None,
        )
        .unwrap();
        server.join().unwrap();
        assert!(result.contains("New height: 3"));
        assert_eq!(storage::load_state(&target).unwrap().chain, expected.chain);
        let _ = fs::remove_dir_all(source);
        let _ = fs::remove_dir_all(target);
    }

    #[test]
    fn syncs_chain_from_peer() {
        let dir_a = temp_dir("a");
        let dir_b = temp_dir("b");
        seed_shared_ca(&dir_a, &dir_b);
        init_validator(&dir_a, "node-a", "s-a");
        init_validator(&dir_b, "node-b", "s-b");

        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "bob", 10, 1, "");
        tx.sign(&signer);
        commands::cmd_submit_tx(
            &dir_a,
            SubmitTxArgs {
                id: tx.id,
                from: tx.from,
                to: tx.to,
                amount: tx.amount,
                nonce: tx.nonce,
                signature: tx.signature,
                broadcast: None,
            },
        )
        .unwrap();
        commands::cmd_propose_block(&dir_a, 150, 0, false, None).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dir_a_clone = dir_a.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&dir_a_clone, stream);
            }
        });

        thread::sleep(Duration::from_millis(50));
        let msg = commands::cmd_sync(&dir_b, &addr, &PeerTransport::Plaintext, None).unwrap();
        assert!(msg.contains("New height: 1"));

        let b = storage::load_state(&dir_b).unwrap();
        let a = storage::load_state(&dir_a).unwrap();
        assert_eq!(b.chain.len(), a.chain.len());
        assert_eq!(b.chain.last().unwrap().hash, a.chain.last().unwrap().hash);

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn account_devnet_sync_replays_balances_and_removes_stale_pending_transfer() {
        let source = temp_dir("account-source");
        let target = temp_dir("account-target");
        seed_shared_ca(&source, &target);
        let sender_key = crate::crypto::generate_signing_key().unwrap();
        let recipient_key = crate::crypto::generate_signing_key().unwrap();
        let sender = crate::crypto::verifying_key_to_hex(&sender_key.verifying_key());
        let recipient = crate::crypto::verifying_key_to_hex(&recipient_key.verifying_key());
        let allocations = source.join("allocations.json");
        fs::write(
            &allocations,
            serde_json::to_vec(&[crate::Allocation {
                account: sender.clone(),
                amount: 100,
            }])
            .unwrap(),
        )
        .unwrap();
        for (dir, id) in [(&source, "source"), (&target, "target")] {
            commands::cmd_init_with_allocations(
                dir,
                validator_args(id, id, "account-test", "transfers"),
                Some(&allocations),
            )
            .unwrap();
        }
        let manifest = storage::load_state(&source).unwrap().manifest;
        for (dir, id) in [(&source, "confirmed"), (&target, "stale")] {
            let mut tx = Transaction::new(id, "", &recipient, 25, 1, "");
            tx.sign_transfer(&manifest, &sender_key);
            submit_tx_internal(dir, tx).unwrap();
        }
        commands::cmd_propose_block(&source, 150, 0, false, None).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let source_dir = source.clone();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_client(&source_dir, stream).unwrap();
        });
        commands::cmd_sync(&target, &address, &PeerTransport::Plaintext, None).unwrap();
        server.join().unwrap();
        let synced = storage::load_state(&target).unwrap();
        assert!(synced.mempool.is_empty());
        assert_eq!(synced.chain, storage::load_state(&source).unwrap().chain);
        let chain = synced.blockchain().unwrap();
        assert_eq!(
            chain.account(&sender),
            Some(crate::Account {
                balance: 75,
                last_nonce: 1
            })
        );
        assert_eq!(
            chain.account(&recipient),
            Some(crate::Account {
                balance: 25,
                last_nonce: 0
            })
        );
        let _ = fs::remove_dir_all(source);
        let _ = fs::remove_dir_all(target);
    }

    #[test]
    fn sync_updates_revocations_without_chain_growth() {
        let local_dir = temp_dir("sync_revocation_update_local");
        let peer_dir = temp_dir("sync_revocation_update_peer");
        seed_shared_ca(&local_dir, &peer_dir);
        init_validator(&local_dir, "node-local", "serial-local");
        init_validator(&peer_dir, "node-peer", "serial-peer");
        commands::cmd_propose_block(&local_dir, 150, 0, true, None).unwrap();

        let mut peer_state = storage::load_state(&peer_dir).unwrap();
        peer_state
            .revocations
            .revoke(crate::auth::RevocationRecord {
                serial: "serial-revoked".into(),
                revoked_at: 100,
                effective_at_height: 1,
                reason: "test".into(),
            })
            .unwrap();
        let ca = storage::load_ca_signing_key(&peer_dir).unwrap();
        peer_state.revocations.sign(
            &peer_state.manifest.trusted_ca_id,
            &peer_state.manifest.network_id,
            &peer_state.manifest.chain_id,
            &ca,
        );
        storage::save_state(&peer_dir, &peer_state).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let peer_dir_clone = peer_dir.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&peer_dir_clone, stream);
            }
        });
        thread::sleep(Duration::from_millis(50));

        let result =
            commands::cmd_sync(&local_dir, &address, &PeerTransport::Plaintext, None).unwrap();
        assert!(result.contains("revocations updated"));
        let local_state = storage::load_state(&local_dir).unwrap();
        assert_eq!(local_state.chain.len(), 2);
        assert_eq!(local_state.revocations, peer_state.revocations);
        let _ = fs::remove_dir_all(local_dir);
        let _ = fs::remove_dir_all(peer_dir);
    }

    #[test]
    fn sync_rejects_revocation_list_rollback() {
        let local_dir = temp_dir("sync_revocation_local");
        let peer_dir = temp_dir("sync_revocation_peer");
        seed_shared_ca(&local_dir, &peer_dir);
        init_validator(&local_dir, "node-local", "serial-local");
        init_validator(&peer_dir, "node-peer", "serial-peer");
        commands::cmd_propose_block(&local_dir, 150, 0, true, None).unwrap();
        let mut local_state = storage::load_state(&local_dir).unwrap();
        local_state
            .revocations
            .revoke(crate::auth::RevocationRecord {
                serial: "serial-revoked".into(),
                revoked_at: 100,
                effective_at_height: 1,
                reason: "test".into(),
            })
            .unwrap();
        let ca = storage::load_ca_signing_key(&local_dir).unwrap();
        local_state.revocations.sign(
            &local_state.manifest.trusted_ca_id,
            &local_state.manifest.network_id,
            &local_state.manifest.chain_id,
            &ca,
        );
        storage::save_state(&local_dir, &local_state).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let peer_dir_clone = peer_dir.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&peer_dir_clone, stream);
            }
        });
        thread::sleep(Duration::from_millis(50));

        let before = storage::load_state(&local_dir).unwrap();
        let error =
            commands::cmd_sync(&local_dir, &address, &PeerTransport::Plaintext, None).unwrap_err();
        assert!(error.to_string().contains("omits or changes"));
        let after = storage::load_state(&local_dir).unwrap();
        assert_eq!(after.revocations, before.revocations);
        assert_eq!(after.chain, before.chain);
        let _ = fs::remove_dir_all(local_dir);
        let _ = fs::remove_dir_all(peer_dir);
    }

    #[test]
    fn sync_rejects_longer_divergent_chain_without_mutating_state() {
        let local_dir = temp_dir("sync_divergent_local");
        let peer_dir = temp_dir("sync_divergent_peer");
        seed_shared_ca(&local_dir, &peer_dir);
        init_validator(&local_dir, "node-local", "serial-local");
        init_validator(&peer_dir, "node-peer", "serial-peer");

        for (dir, recipient) in [(&local_dir, "local-branch"), (&peer_dir, "peer-branch")] {
            let signer = generate_signing_key().unwrap();
            let mut transaction =
                Transaction::new(format!("tx-{recipient}"), "", recipient, 1, 1, "");
            transaction.sign(&signer);
            commands::cmd_submit_tx(
                dir,
                SubmitTxArgs {
                    id: transaction.id,
                    from: transaction.from,
                    to: transaction.to,
                    amount: transaction.amount,
                    nonce: transaction.nonce,
                    signature: transaction.signature,
                    broadcast: None,
                },
            )
            .unwrap();
            commands::cmd_propose_block(dir, 150, 0, false, None).unwrap();
        }
        commands::cmd_propose_block(&peer_dir, 160, 1, true, None).unwrap();

        let before = storage::load_state(&local_dir).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let peer_dir_clone = peer_dir.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&peer_dir_clone, stream);
            }
        });
        thread::sleep(Duration::from_millis(50));

        let error =
            commands::cmd_sync(&local_dir, &address, &PeerTransport::Plaintext, None).unwrap_err();
        assert!(error.to_string().contains("does not extend local history"));
        let after = storage::load_state(&local_dir).unwrap();
        assert_eq!(after.chain, before.chain);
        assert_eq!(after.revocations, before.revocations);
        assert_eq!(after.mempool, before.mempool);
        let _ = fs::remove_dir_all(local_dir);
        let _ = fs::remove_dir_all(peer_dir);
    }

    #[test]
    fn sync_rejects_different_network_manifest() {
        let dir_a = temp_dir("manifest_a");
        let dir_b = temp_dir("manifest_b");
        seed_shared_ca(&dir_a, &dir_b);
        init_validator_on_network(&dir_a, "node-a", "s-a", "network-a", "chain-a");
        init_validator_on_network(&dir_b, "node-b", "s-b", "network-b", "chain-a");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dir_a_clone = dir_a.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&dir_a_clone, stream);
            }
        });

        thread::sleep(Duration::from_millis(50));
        let err = commands::cmd_sync(&dir_b, &addr, &PeerTransport::Plaintext, None).unwrap_err();
        assert!(err.to_string().contains("manifest mismatch"));

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[test]
    fn sync_rejects_different_chain_id() {
        let dir_a = temp_dir("chain_a");
        let dir_b = temp_dir("chain_b");
        seed_shared_ca(&dir_a, &dir_b);
        init_validator_on_network(&dir_a, "node-a", "s-a", "creamchain-local", "chain-a");
        init_validator_on_network(&dir_b, "node-b", "s-b", "creamchain-local", "chain-b");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let dir_a_clone = dir_a.clone();
        thread::spawn(move || {
            if let Some(stream) = listener.incoming().flatten().next() {
                let _ = super::handle_client(&dir_a_clone, stream);
            }
        });

        thread::sleep(Duration::from_millis(50));
        let err = commands::cmd_sync(&dir_b, &addr, &PeerTransport::Plaintext, None).unwrap_err();
        assert!(err.to_string().contains("manifest mismatch"));

        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }
}
