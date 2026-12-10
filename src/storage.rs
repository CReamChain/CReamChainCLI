use crate::auth::{NodeCertificate, NodeIdentity, NodeRole, RevocationList};
use crate::chain::Blockchain;
use crate::crypto::{
    CryptoError, generate_signing_key, sign_payload_hex, signing_key_from_hex, signing_key_to_hex,
    verifying_key_to_hex,
};
use crate::manifest::MANIFEST_VERSION;
use crate::manifest::NetworkManifest;
use crate::model::{Block, Transaction};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_FILE_NAME: &str = "state.json";
pub const CA_KEY_FILE_NAME: &str = "ca.key";
pub const NODE_KEY_FILE_NAME: &str = "node.key";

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
        self.manifest
            .validate()
            .map_err(crate::model::ChainError::InvalidManifest)?;
        let genesis = self
            .chain
            .first()
            .ok_or(crate::model::ChainError::EmptyChain)?;
        self.manifest
            .validate_genesis(genesis)
            .map_err(crate::model::ChainError::InvalidManifest)?;
        Blockchain::from_blocks(
            self.manifest.trusted_ca_id.clone(),
            self.manifest.trusted_ca_public_key.clone(),
            self.manifest.network_id.clone(),
            self.manifest.chain_id.clone(),
            self.chain.clone(),
        )
    }

    pub fn replace_chain(&mut self, chain: Blockchain) {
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
    let path = state_path(data_dir);
    if !path.exists() {
        return Err(StorageError::NotInitialized(path));
    }
    let raw = fs::read_to_string(path)?;
    let state: NodeState = serde_json::from_str(&raw)?;
    let chain = state.blockchain()?;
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
        .validate_authorized(&state.revocations, current_unix_time()?)
        .map_err(StorageError::Chain)?;
    Ok(state)
}

pub fn save_state(data_dir: &Path, state: &NodeState) -> Result<(), StorageError> {
    fs::create_dir_all(data_dir)?;
    let raw = serde_json::to_string_pretty(state)?;
    let path = state_path(data_dir);
    let temp_path = path.with_extension("json.tmp");
    fs::write(&temp_path, raw)?;
    fs::rename(temp_path, path)?;
    Ok(())
}

fn write_key_file(path: &Path, hex_key: &str) -> Result<(), StorageError> {
    fs::write(path, hex_key)?;
    Ok(())
}

fn read_key_file(path: &Path) -> Result<String, StorageError> {
    if !path.exists() {
        return Err(StorageError::MissingKey(path.to_path_buf()));
    }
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
    pub node_id: String,
    pub role: NodeRole,
    pub cert_serial: String,
    pub cert_not_before: u64,
    pub cert_not_after: u64,
    pub timestamp: u64,
    pub network_id: String,
    pub chain_id: String,
}

pub fn init_state(data_dir: &Path, config: InitConfig) -> Result<NodeState, StorageError> {
    let path = state_path(data_dir);
    if path.exists() {
        return Err(StorageError::AlreadyInitialized(path));
    }
    fs::create_dir_all(data_dir)?;

    // Local CA keypair (MVP convenience for local bootstrap; do not commit key files).
    // If ca.key is pre-seeded in data dir, reuse it (enables multi-node setups sharing one CA).
    let ca_signing = if ca_key_path(data_dir).exists() {
        load_ca_signing_key(data_dir)?
    } else {
        let k = generate_signing_key()?;
        write_key_file(&ca_key_path(data_dir), &signing_key_to_hex(&k))?;
        k
    };
    let ca_public_key = verifying_key_to_hex(&ca_signing.verifying_key());

    // Node keypair is always created (or reused if pre-seeded).
    let node_signing = if node_key_path(data_dir).exists() {
        load_node_signing_key(data_dir)?
    } else {
        let k = generate_signing_key()?;
        write_key_file(&node_key_path(data_dir), &signing_key_to_hex(&k))?;
        k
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

    let node = NodeIdentity {
        node_id: config.node_id.clone(),
        role: config.role,
        public_key: Some(node_public_key.clone()),
        certificate,
    };

    let mut manifest = NetworkManifest::new(config.trusted_ca_id, ca_public_key);
    manifest.network_id = config.network_id;
    manifest.chain_id = config.chain_id;
    manifest.genesis_hash = manifest.expected_genesis().hash;
    manifest.validate().map_err(StorageError::InvalidState)?;
    let genesis = manifest.expected_genesis();
    let chain = Blockchain::new(
        manifest.trusted_ca_id.clone(),
        manifest.trusted_ca_public_key.clone(),
        manifest.network_id.clone(),
        manifest.chain_id.clone(),
        genesis,
    )?;
    let mut revocations = RevocationList::new();
    revocations.sign(
        &manifest.trusted_ca_id,
        &manifest.network_id,
        &manifest.chain_id,
        &ca_signing,
    );
    let state = NodeState {
        manifest,
        node,
        revocations,
        chain: chain.into_blocks(),
        mempool: Vec::new(),
        peers: Vec::new(),
    };
    save_state(data_dir, &state)?;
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
                node_id: "node-1".into(),
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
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
    fn init_fails_when_already_initialized() {
        let dir = temp_dir("double_init");
        let cfg = InitConfig {
            trusted_ca_id: "local-ca".into(),
            node_id: "node-1".into(),
            role: NodeRole::AuthorizedValidator,
            cert_serial: "s1".into(),
            cert_not_before: 0,
            cert_not_after: u64::MAX,
            timestamp: 100,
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
                node_id: "node-1".into(),
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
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

    #[test]
    fn state_with_mempool_roundtrips() {
        let dir = temp_dir("mempool");
        let mut state = init_state(
            &dir,
            InitConfig {
                trusted_ca_id: "local-ca".into(),
                node_id: "node-1".into(),
                role: NodeRole::AuthorizedValidator,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap();
        state
            .mempool
            .push(Transaction::new("tx1", "a", "b", 10, 1, "sig"));
        save_state(&dir, &state).unwrap();
        let loaded = load_state(&dir).unwrap();
        assert_eq!(loaded.mempool.len(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
