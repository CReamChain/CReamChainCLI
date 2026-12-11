use crate::auth::{NodeCertificate, NodeIdentity, NodeRole, RevocationList};
use crate::chain::Blockchain;
use crate::crypto::{
    CryptoError, generate_signing_key, sign_payload_hex, signing_key_from_hex, signing_key_to_hex,
    verifying_key_to_hex,
};
use crate::limits::{self, MAX_STATE_FILE_BYTES};
pub use crate::limits::{MAX_MEMPOOL_BYTES, MAX_MEMPOOL_TRANSACTIONS, MAX_TRANSACTION_BYTES};
use crate::manifest::MANIFEST_VERSION;
use crate::manifest::NetworkManifest;
use crate::model::{Block, Transaction};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const STATE_FILE_NAME: &str = "state.json";
pub const CA_KEY_FILE_NAME: &str = "ca.key";
pub const NODE_KEY_FILE_NAME: &str = "node.key";
const STATE_LOCK_FILE_NAME: &str = "state.lock";
const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeState {
    pub manifest: NetworkManifest,
    pub node: NodeIdentity,
    pub revocations: RevocationList,
    pub chain: Vec<Block>,
    pub mempool: Vec<Transaction>,
    #[serde(default)]
    pub peers: Vec<String>,
}

impl NodeState {
    pub fn blockchain(&self) -> Result<Blockchain, crate::model::ChainError> {
        Blockchain::from_manifest(&self.manifest, self.chain.clone())
    }

    pub(crate) fn validate_pending_addition(
        &self,
        tx: &Transaction,
    ) -> Result<(), crate::ChainError> {
        if self.manifest.allocations.is_none() {
            return tx.verify_signature().map_err(|reason| {
                crate::ChainError::InvalidTransactionSignature {
                    id: tx.id.clone(),
                    reason,
                }
            });
        }
        if self.mempool.iter().any(|pending| pending.from == tx.from) {
            return Err(crate::ChainError::InvalidTransfer {
                id: tx.id.clone(),
                reason: "sender already has a pending transfer".into(),
            });
        }
        self.blockchain()?.validate_pending(tx)
    }

    pub fn replace_chain(&mut self, chain: Blockchain) {
        chain.revalidate_pending(&mut self.mempool);
        self.chain = chain.into_blocks();
    }
}

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Chain(crate::model::ChainError),
    Crypto(CryptoError),
    AlreadyInitialized(PathBuf),
    NotInitialized(PathBuf),
    StateLockTimeout(PathBuf),
    MissingKey(PathBuf),
    InvalidState(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Chain(e) => write!(f, "chain validation error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::AlreadyInitialized(p) => {
                write!(f, "node state already initialized: {}", p.display())
            }
            Self::NotInitialized(p) => write!(f, "node state not initialized: {}", p.display()),
            Self::StateLockTimeout(p) => {
                write!(f, "timed out waiting for state lock: {}", p.display())
            }
            Self::MissingKey(p) => write!(f, "missing key file: {}", p.display()),
            Self::InvalidState(e) => write!(f, "invalid state: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<std::io::Error> for StorageError {
    fn from(v: std::io::Error) -> Self {
        Self::Io(v)
    }
}
impl From<serde_json::Error> for StorageError {
    fn from(v: serde_json::Error) -> Self {
        Self::Json(v)
    }
}
impl From<crate::model::ChainError> for StorageError {
    fn from(v: crate::model::ChainError) -> Self {
        Self::Chain(v)
    }
}
impl From<CryptoError> for StorageError {
    fn from(v: CryptoError) -> Self {
        Self::Crypto(v)
    }
}

pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE_NAME)
}

fn state_lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_LOCK_FILE_NAME)
}

pub(crate) struct StateLock {
    _file: fs::File,
}

impl StateLock {
    pub(crate) fn acquire(data_dir: &Path) -> Result<Self, StorageError> {
        fs::create_dir_all(data_dir)?;
        let path = state_lock_path(data_dir);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= STATE_LOCK_TIMEOUT {
                        return Err(StorageError::StateLockTimeout(path));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(StorageError::Io(error)),
            }
        }
    }
}
pub fn ca_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CA_KEY_FILE_NAME)
}
pub fn node_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(NODE_KEY_FILE_NAME)
}

fn current_unix_time() -> Result<u64, StorageError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| StorageError::InvalidState(format!("system clock is before Unix epoch: {e}")))?
        .as_secs())
}

pub fn load_state(data_dir: &Path) -> Result<NodeState, StorageError> {
    let _lock = StateLock::acquire(data_dir)?;
    load_state_unlocked(data_dir)
}

pub(crate) fn load_state_unlocked(data_dir: &Path) -> Result<NodeState, StorageError> {
    let path = state_path(data_dir);
    if !path.exists() {
        return Err(StorageError::NotInitialized(path));
    }
    let file = OpenOptions::new().read(true).open(&path)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_STATE_FILE_BYTES as u64 {
        return Err(StorageError::InvalidState(
            "state file exceeds configured byte limit".into(),
        ));
    }
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_STATE_FILE_BYTES {
        return Err(StorageError::InvalidState(
            "state file exceeds configured byte limit".into(),
        ));
    }
    let state: NodeState = serde_json::from_slice(&raw)?;
    let chain = state.blockchain()?;
    validate_mempool_limits(&state.mempool).map_err(StorageError::InvalidState)?;
    state
        .revocations
        .verify(
            &state.manifest.trusted_ca_id,
            &state.manifest.trusted_ca_public_key,
            &state.manifest.network_id,
            &state.manifest.chain_id,
        )
        .map_err(StorageError::InvalidState)?;
    chain
        .validate_authorized(&state.revocations)
        .map_err(StorageError::Chain)?;
    let mut senders = std::collections::HashSet::new();
    for transaction in &state.mempool {
        chain
            .validate_pending(transaction)
            .map_err(|error| StorageError::InvalidState(error.to_string()))?;
        if state.manifest.allocations.is_some() && !senders.insert(&transaction.from) {
            return Err(StorageError::InvalidState(
                "multiple pending transfers from one sender".into(),
            ));
        }
    }
    let mut transaction_ids = std::collections::BTreeSet::new();
    if state
        .mempool
        .iter()
        .any(|transaction| !transaction_ids.insert(transaction.id.as_str()))
    {
        return Err(StorageError::InvalidState(
            "duplicate transaction id in mempool".into(),
        ));
    }
    Ok(state)
}

pub fn validate_mempool_limits(mempool: &[Transaction]) -> Result<(), String> {
    if mempool.len() > limits::MAX_MEMPOOL_TRANSACTIONS {
        return Err("mempool exceeds configured transaction limit".into());
    }
    let mut total_bytes = 0usize;
    for transaction in mempool {
        total_bytes = total_bytes
            .checked_add(transaction_size(transaction)?)
            .ok_or_else(|| "mempool size overflow".to_string())?;
        if total_bytes > limits::MAX_MEMPOOL_BYTES {
            return Err("mempool exceeds configured byte limit".into());
        }
    }
    Ok(())
}

pub fn validate_mempool_addition(
    mempool: &[Transaction],
    transaction: &Transaction,
) -> Result<(), String> {
    if mempool.len() >= limits::MAX_MEMPOOL_TRANSACTIONS {
        return Err("mempool transaction limit reached".into());
    }
    let total_bytes = mempool.iter().try_fold(0usize, |total, existing| {
        total
            .checked_add(transaction_size(existing)?)
            .ok_or_else(|| "mempool size overflow".to_string())
    })?;
    let candidate_bytes = total_bytes
        .checked_add(transaction_size(transaction)?)
        .ok_or_else(|| "mempool size overflow".to_string())?;
    if candidate_bytes > limits::MAX_MEMPOOL_BYTES {
        return Err("mempool exceeds configured byte limit".into());
    }
    Ok(())
}

fn transaction_size(transaction: &Transaction) -> Result<usize, String> {
    limits::transaction_size(transaction)
}

pub fn save_state(data_dir: &Path, state: &NodeState) -> Result<(), StorageError> {
    let _lock = StateLock::acquire(data_dir)?;
    save_state_unlocked(data_dir, state)
}

pub(crate) fn save_state_unlocked(data_dir: &Path, state: &NodeState) -> Result<(), StorageError> {
    validate_mempool_limits(&state.mempool).map_err(StorageError::InvalidState)?;
    fs::create_dir_all(data_dir)?;
    limits::chain_size(&state.chain).map_err(StorageError::InvalidState)?;
    let raw = serde_json::to_vec(state)?;
    if raw.len() > MAX_STATE_FILE_BYTES {
        return Err(StorageError::InvalidState(
            "state file exceeds configured byte limit".into(),
        ));
    }
    write_atomically(&state_path(data_dir), &raw)?;
    Ok(())
}

pub(crate) fn write_atomically(path: &Path, raw: &[u8]) -> std::io::Result<()> {
    let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = path.with_extension(format!("{}.{}.tmp", std::process::id(), id));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path)?;
    let result = (|| {
        file.write_all(raw)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result?;
    Ok(())
}

fn write_key_file(path: &Path, hex_key: &str) -> Result<(), StorageError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(hex_key.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn validate_key_file_permissions(path: &Path) -> Result<(), StorageError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(StorageError::MissingKey(path.to_path_buf()));
        }
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() {
        return Err(StorageError::InvalidState(format!(
            "key path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(StorageError::InvalidState(format!(
                "key file permissions expose the key to group/others: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn read_key_file(path: &Path) -> Result<String, StorageError> {
    validate_key_file_permissions(path)?;
    Ok(fs::read_to_string(path)?.trim().to_string())
}

pub fn load_node_signing_key(data_dir: &Path) -> Result<ed25519_dalek::SigningKey, StorageError> {
    let hex_key = read_key_file(&node_key_path(data_dir))?;
    Ok(signing_key_from_hex(&hex_key)?)
}

pub fn load_ca_signing_key(data_dir: &Path) -> Result<ed25519_dalek::SigningKey, StorageError> {
    let hex_key = read_key_file(&ca_key_path(data_dir))?;
    Ok(signing_key_from_hex(&hex_key)?)
}

#[derive(Clone)]
pub struct InitConfig {
    pub trusted_ca_id: String,
    pub trusted_ca_public_key: Option<String>,
    pub node_id: String,
    pub node_certificate: Option<NodeCertificate>,
    pub revocations: Option<RevocationList>,
    pub role: NodeRole,
    pub cert_serial: String,
    pub cert_not_before: u64,
    pub cert_not_after: u64,
    pub timestamp: u64,
    pub network_id: String,
    pub chain_id: String,
    pub provision_local_ca: bool,
}

pub fn init_state(data_dir: &Path, config: InitConfig) -> Result<NodeState, StorageError> {
    init_state_with_allocations(data_dir, config, None)
}

pub(crate) fn init_state_with_allocations(
    data_dir: &Path,
    config: InitConfig,
    allocations: Option<Vec<crate::Allocation>>,
) -> Result<NodeState, StorageError> {
    let mut manifest = NetworkManifest::new(&config.trusted_ca_id, "pending");
    if let Some(allocations) = allocations {
        manifest
            .set_allocations(allocations)
            .map_err(StorageError::InvalidState)?;
    }
    let _lock = StateLock::acquire(data_dir)?;
    let path = state_path(data_dir);
    if path.exists() {
        return Err(StorageError::AlreadyInitialized(path));
    }
    fs::create_dir_all(data_dir)?;

    if config.provision_local_ca
        && (config.trusted_ca_public_key.is_some()
            || config.node_certificate.is_some()
            || config.revocations.is_some())
    {
        return Err(StorageError::InvalidState(
            "local CA provisioning conflicts with externally issued materials".into(),
        ));
    }
    if !config.provision_local_ca && config.trusted_ca_public_key.is_none() {
        return Err(StorageError::InvalidState(
            "trusted CA public key is required".into(),
        ));
    }
    if !config.provision_local_ca && config.revocations.is_none() {
        return Err(StorageError::InvalidState(
            "signed revocation list is required".into(),
        ));
    }
    if config.role == NodeRole::AuthorizedValidator
        && !config.provision_local_ca
        && config.node_certificate.is_none()
    {
        return Err(StorageError::InvalidState(
            "node certificate is required for validators".into(),
        ));
    }
    if config.provision_local_ca && config.role == NodeRole::Observer {
        match fs::symlink_metadata(node_key_path(data_dir)) {
            Ok(_) => {
                return Err(StorageError::InvalidState(
                    "observer init must not reuse a provisioned node private key".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if config.role == NodeRole::Observer && config.node_certificate.is_some() {
        return Err(StorageError::InvalidState(
            "observer init must not receive a validator certificate".into(),
        ));
    }
    let (ca_public_key, public_key, certificate, revocations) = if config.provision_local_ca {
        let ca_signing = match fs::symlink_metadata(ca_key_path(data_dir)) {
            Ok(_) => load_ca_signing_key(data_dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = generate_signing_key()?;
                write_key_file(&ca_key_path(data_dir), &signing_key_to_hex(&key))?;
                key
            }
            Err(error) => return Err(error.into()),
        };
        let node_signing = match fs::symlink_metadata(node_key_path(data_dir)) {
            Ok(_) => load_node_signing_key(data_dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let key = generate_signing_key()?;
                write_key_file(&node_key_path(data_dir), &signing_key_to_hex(&key))?;
                key
            }
            Err(error) => return Err(error.into()),
        };
        let node_public_key = verifying_key_to_hex(&node_signing.verifying_key());
        let certificate = match config.role {
            NodeRole::AuthorizedValidator => {
                let mut cert = NodeCertificate {
                    version: MANIFEST_VERSION,
                    network_id: config.network_id.clone(),
                    chain_id: config.chain_id.clone(),
                    node_id: config.node_id.clone(),
                    role: config.role,
                    usage: "block-signing".into(),
                    algorithm: "ed25519".into(),
                    issuer_ca_id: config.trusted_ca_id.clone(),
                    serial: config.cert_serial.clone(),
                    not_before: config.cert_not_before,
                    not_after: config.cert_not_after,
                    node_public_key: node_public_key.clone(),
                    ca_signature: String::new(),
                };
                cert.ca_signature = sign_payload_hex(&ca_signing, &cert.payload_bytes());
                Some(cert)
            }
            NodeRole::Observer => None,
        };
        let mut revocations = RevocationList::new();
        revocations.sign(
            &config.trusted_ca_id,
            &config.network_id,
            &config.chain_id,
            &ca_signing,
        );
        (
            verifying_key_to_hex(&ca_signing.verifying_key()),
            Some(node_public_key),
            certificate,
            revocations,
        )
    } else {
        match fs::symlink_metadata(ca_key_path(data_dir)) {
            Ok(_) => {
                return Err(StorageError::InvalidState(
                    "ca.key must not be present for provisioned init".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let ca_public_key = config.trusted_ca_public_key.ok_or_else(|| {
            StorageError::InvalidState("trusted CA public key is required".into())
        })?;
        let (node_public_key, certificate) = match config.role {
            NodeRole::AuthorizedValidator => {
                let certificate = config.node_certificate.expect("validated above");
                let key = load_node_signing_key(data_dir)?;
                (
                    Some(verifying_key_to_hex(&key.verifying_key())),
                    Some(certificate),
                )
            }
            NodeRole::Observer => (None, None),
        };
        let revocations = config.revocations.expect("validated above");
        (ca_public_key, node_public_key, certificate, revocations)
    };
    let node_public_key = public_key;

    let node = NodeIdentity {
        node_id: config.node_id.clone(),
        role: config.role,
        public_key: node_public_key.clone(),
        certificate,
    };

    manifest.trusted_ca_public_key = ca_public_key;
    manifest.network_id = config.network_id;
    manifest.chain_id = config.chain_id;
    let genesis = manifest.expected_genesis();
    manifest.genesis_hash = genesis.hash.clone();
    let chain = Blockchain::from_manifest(&manifest, vec![genesis])?;
    revocations
        .verify(
            &manifest.trusted_ca_id,
            &manifest.trusted_ca_public_key,
            &manifest.network_id,
            &manifest.chain_id,
        )
        .map_err(StorageError::InvalidState)?;
    if let Some(certificate) = &node.certificate {
        let identity = NodeIdentity {
            node_id: node.node_id.clone(),
            role: node.role,
            public_key: node.public_key.clone(),
            certificate: Some(certificate.clone()),
        };
        crate::auth::can_sign_blocks(
            &identity,
            &manifest.trusted_ca_id,
            &manifest.trusted_ca_public_key,
            &manifest.network_id,
            &manifest.chain_id,
            &revocations,
            crate::auth::BlockAuthorizationContext {
                now: current_unix_time()?,
                height: 1,
            },
        )
        .map_err(|e| StorageError::InvalidState(e.to_string()))?;
    }
    let state = NodeState {
        manifest,
        node,
        revocations,
        chain: chain.into_blocks(),
        mempool: Vec::new(),
        peers: Vec::new(),
    };
    save_state_unlocked(data_dir, &state)?;
    Ok(state)
}

pub fn sign_block_header_for_node(
    data_dir: &Path,
    state: &NodeState,
    header: &crate::model::BlockHeader,
) -> Result<String, StorageError> {
    let node_key = load_node_signing_key(data_dir)?;
    let derived_pub = verifying_key_to_hex(&node_key.verifying_key());
    let expected = state.node.public_key.clone().ok_or_else(|| {
        StorageError::InvalidState("node public key missing for signing".to_string())
    })?;
    if derived_pub != expected {
        return Err(StorageError::InvalidState(
            "node.key does not match node public key in state".to_string(),
        ));
    }
    Ok(sign_payload_hex(
        &node_key,
        &crate::model::Block::signing_payload(header),
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Transaction;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("creamchain_{name}_{nanos}"))
    }

    #[test]
    fn init_save_load_roundtrip() {
        let dir = temp_dir("roundtrip");
        let state = init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                node_id: "node-1".into(),
                node_certificate: None,
                revocations: None,
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                provision_local_ca: true,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap();
        assert_eq!(state.chain.len(), 1);
        assert!(!state.manifest.trusted_ca_public_key.is_empty());
        assert!(state.node.public_key.is_some());
        assert!(ca_key_path(&dir).exists());
        assert!(node_key_path(&dir).exists());
        let loaded = load_state(&dir).unwrap();
        assert_eq!(loaded, state);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn generated_key_files_are_private_on_unix() {
        let dir = temp_dir("private_key_mode");
        init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                node_id: "node-1".into(),
                node_certificate: None,
                revocations: None,
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
                provision_local_ca: true,
            },
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [ca_key_path(&dir), node_key_path(&dir)] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn key_loader_rejects_broad_permissions_on_unix() {
        let dir = temp_dir("broad_key_mode");
        fs::create_dir_all(&dir).unwrap();
        write_key_file(
            &node_key_path(&dir),
            &signing_key_to_hex(&generate_signing_key().unwrap()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(node_key_path(&dir), fs::Permissions::from_mode(0o644)).unwrap();
            let error = load_node_signing_key(&dir).unwrap_err();
            assert!(error.to_string().contains("expose the key to group/others"));
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_loader_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("key_symlink");
        fs::create_dir_all(&dir).unwrap();
        let real_key = dir.join("real-node.key");
        write_key_file(
            &real_key,
            &signing_key_to_hex(&generate_signing_key().unwrap()),
        )
        .unwrap();
        symlink(real_key, node_key_path(&dir)).unwrap();
        let error = load_node_signing_key(&dir).unwrap_err();
        assert!(error.to_string().contains("not a regular file"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn provisioned_validator_init_does_not_create_ca_private_key() {
        use crate::auth::{NodeCertificate, RevocationList};
        use crate::crypto::{generate_signing_key, sign_payload_hex};

        let dir = temp_dir("provisioned_init");
        fs::create_dir_all(&dir).unwrap();
        let ca_key = generate_signing_key().unwrap();
        let node_key = generate_signing_key().unwrap();
        let node_public_key = verifying_key_to_hex(&node_key.verifying_key());
        write_key_file(&node_key_path(&dir), &signing_key_to_hex(&node_key)).unwrap();
        let mut certificate = NodeCertificate {
            version: MANIFEST_VERSION,
            network_id: "creamchain-local".into(),
            chain_id: "creamchain-main".into(),
            node_id: "node-provisioned".into(),
            role: NodeRole::AuthorizedValidator,
            usage: "block-signing".into(),
            algorithm: "ed25519".into(),
            issuer_ca_id: "local-ca".into(),
            serial: "provisioned-serial".into(),
            not_before: 0,
            not_after: u64::MAX,
            node_public_key,
            ca_signature: String::new(),
        };
        certificate.ca_signature = sign_payload_hex(&ca_key, &certificate.payload_bytes());
        let mut revocations = RevocationList::new();
        revocations.sign("local-ca", "creamchain-local", "creamchain-main", &ca_key);
        let config = InitConfig {
            trusted_ca_id: "local-ca".into(),
            trusted_ca_public_key: Some(verifying_key_to_hex(&ca_key.verifying_key())),
            node_id: "node-provisioned".into(),
            node_certificate: Some(certificate),
            revocations: Some(revocations),
            role: NodeRole::AuthorizedValidator,
            cert_serial: "ignored-in-provisioned-mode".into(),
            cert_not_before: 0,
            cert_not_after: u64::MAX,
            timestamp: 100,
            network_id: "creamchain-local".into(),
            chain_id: "creamchain-main".into(),
            provision_local_ca: false,
        };

        let state = init_state(&dir, config).unwrap();
        assert!(!ca_key_path(&dir).exists());
        assert!(node_key_path(&dir).exists());
        assert_eq!(state.node.node_id, "node-provisioned");
        assert!(load_state(&dir).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn provisioned_init_rejects_existing_ca_private_key() {
        use crate::auth::{NodeCertificate, RevocationList};
        use crate::crypto::{generate_signing_key, sign_payload_hex};

        let dir = temp_dir("provisioned_ca_key_present");
        fs::create_dir_all(&dir).unwrap();
        let ca_key = generate_signing_key().unwrap();
        let node_key = generate_signing_key().unwrap();
        let node_public_key = verifying_key_to_hex(&node_key.verifying_key());
        write_key_file(&node_key_path(&dir), &signing_key_to_hex(&node_key)).unwrap();
        let mut certificate = NodeCertificate {
            version: MANIFEST_VERSION,
            network_id: "creamchain-local".into(),
            chain_id: "creamchain-main".into(),
            node_id: "node-provisioned".into(),
            role: NodeRole::AuthorizedValidator,
            usage: "block-signing".into(),
            algorithm: "ed25519".into(),
            issuer_ca_id: "local-ca".into(),
            serial: "serial".into(),
            not_before: 0,
            not_after: u64::MAX,
            node_public_key,
            ca_signature: String::new(),
        };
        certificate.ca_signature = sign_payload_hex(&ca_key, &certificate.payload_bytes());
        let mut revocations = RevocationList::new();
        revocations.sign("local-ca", "creamchain-local", "creamchain-main", &ca_key);
        write_key_file(&ca_key_path(&dir), "must-be-rejected").unwrap();
        let error = init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: Some(verifying_key_to_hex(&ca_key.verifying_key())),
                node_id: "node-provisioned".into(),
                node_certificate: Some(certificate),
                revocations: Some(revocations),
                role: NodeRole::AuthorizedValidator,
                cert_serial: "serial".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
                provision_local_ca: false,
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("ca.key must not be present"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_fails_when_already_initialized() {
        let dir = temp_dir("double_init");
        let cfg = InitConfig {
            trusted_ca_id: "local-ca".into(),
            trusted_ca_public_key: None,
            node_id: "node-1".into(),
            node_certificate: None,
            revocations: None,
            role: NodeRole::AuthorizedValidator,
            cert_serial: "s1".into(),
            cert_not_before: 0,
            cert_not_after: u64::MAX,
            timestamp: 100,
            provision_local_ca: true,
            network_id: "creamchain-local".into(),
            chain_id: "creamchain-main".into(),
        };
        init_state(&dir, cfg.clone()).unwrap();
        let err = init_state(&dir, cfg).unwrap_err();
        assert!(matches!(err, StorageError::AlreadyInitialized(_)));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_rejects_tampered_manifest_genesis() {
        let dir = temp_dir("tampered_manifest");
        init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                node_id: "node-1".into(),
                node_certificate: None,
                revocations: None,
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                provision_local_ca: true,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap();
        let mut state = load_state(&dir).unwrap();
        state.manifest.genesis_hash = "forged-genesis".into();
        fs::write(state_path(&dir), serde_json::to_string(&state).unwrap()).unwrap();

        let err = load_state(&dir).unwrap_err();
        assert!(err.to_string().contains("manifest genesis_hash"));
        let _ = fs::remove_dir_all(dir);
    }

    fn initialized_validator(dir: &Path) -> NodeState {
        init_state(
            dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                node_id: "node-1".into(),
                node_certificate: None,
                revocations: None,
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                provision_local_ca: true,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn mempool_transaction_size_and_aggregate_budget_are_enforced() {
        let dir = temp_dir("mempool_budgets");
        let _state = initialized_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();

        let mut oversized =
            Transaction::new("tx-large", "", "x".repeat(MAX_TRANSACTION_BYTES), 1, 1, "");
        oversized.sign(&signer);
        assert!(
            validate_mempool_addition(&[], &oversized)
                .unwrap_err()
                .contains("configured size limit")
        );

        let mut transactions = Vec::new();
        for index in 0..20 {
            let mut transaction = Transaction::new(
                format!("tx-{index}"),
                "",
                "b".repeat(MAX_TRANSACTION_BYTES - 512),
                1,
                index,
                "",
            );
            transaction.sign(&signer);
            transactions.push(transaction);
        }
        assert!(
            validate_mempool_limits(&transactions)
                .unwrap_err()
                .contains("byte limit")
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_state_file_over_byte_budget_before_parsing() {
        let dir = temp_dir("oversized_state");
        initialized_validator(&dir);
        OpenOptions::new()
            .write(true)
            .open(state_path(&dir))
            .unwrap()
            .set_len(MAX_STATE_FILE_BYTES as u64 + 1)
            .unwrap();
        assert!(
            load_state(&dir)
                .unwrap_err()
                .to_string()
                .contains("state file exceeds configured byte limit")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_rejects_mempool_over_byte_budget() {
        let dir = temp_dir("oversized_mempool");
        let mut state = initialized_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        for index in 0..20 {
            let mut transaction = Transaction::new(
                format!("tx-{index}"),
                "",
                "b".repeat(MAX_TRANSACTION_BYTES - 512),
                1,
                index,
                "",
            );
            transaction.sign(&signer);
            state.mempool.push(transaction);
        }
        fs::write(state_path(&dir), serde_json::to_vec(&state).unwrap()).unwrap();

        let error = load_state(&dir).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("mempool exceeds configured byte limit")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_rejects_invalid_transaction_signature_in_mempool() {
        let dir = temp_dir("invalid_mempool_signature");
        let mut state = initialized_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut transaction = Transaction::new("tx-invalid", "", "bob", 10, 1, "");
        transaction.sign(&signer);
        transaction.amount += 1;
        state.mempool.push(transaction);
        save_state(&dir, &state).unwrap();

        let error = load_state(&dir).unwrap_err();
        assert!(
            error.to_string().contains("invalid transaction signature"),
            "unexpected load error: {error}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn load_rejects_duplicate_transaction_ids_in_mempool() {
        let dir = temp_dir("duplicate_mempool_id");
        let mut state = initialized_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut first = Transaction::new("tx-duplicate", "", "bob", 10, 1, "");
        first.sign(&signer);
        let mut second = Transaction::new("tx-duplicate", "", "carol", 12, 2, "");
        second.sign(&signer);
        state.mempool = vec![first, second];
        save_state(&dir, &state).unwrap();

        let error = load_state(&dir).unwrap_err();
        assert!(error.to_string().contains("duplicate transaction id"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn state_with_mempool_roundtrips() {
        let dir = temp_dir("mempool");
        let mut state = init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                node_id: "node-1".into(),
                node_certificate: None,
                revocations: None,
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                provision_local_ca: true,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap();
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "b", 10, 1, "");
        tx.sign(&signer);
        state.mempool.push(tx);
        save_state(&dir, &state).unwrap();
        let loaded = load_state(&dir).unwrap();
        assert_eq!(loaded.mempool.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
