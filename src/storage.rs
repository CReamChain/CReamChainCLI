use crate::auth::{NodeCertificate, NodeIdentity, NodeRole, RevocationList};
use crate::chain::{Blockchain, make_genesis_block};
use crate::model::{Block, Transaction};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const STATE_FILE_NAME: &str = "state.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeState {
    pub trusted_ca_id: String,
    pub node: NodeIdentity,
    pub revocations: RevocationList,
    pub chain: Vec<Block>,
    pub mempool: Vec<Transaction>,
}

impl NodeState {
    pub fn blockchain(&self) -> Result<Blockchain, crate::model::ChainError> {
        Blockchain::from_blocks(self.trusted_ca_id.clone(), self.chain.clone())
    }

    pub fn replace_chain(&mut self, chain: Blockchain) {
        self.trusted_ca_id = chain.trusted_ca_id().to_string();
        self.chain = chain.into_blocks();
    }
}

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Chain(crate::model::ChainError),
    AlreadyInitialized(PathBuf),
    NotInitialized(PathBuf),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Chain(e) => write!(f, "chain validation error: {e}"),
            Self::AlreadyInitialized(p) => {
                write!(f, "node state already initialized: {}", p.display())
            }
            Self::NotInitialized(p) => write!(f, "node state not initialized: {}", p.display()),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<std::io::Error> for StorageError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<serde_json::Error> for StorageError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}
impl From<crate::model::ChainError> for StorageError {
    fn from(value: crate::model::ChainError) -> Self {
        Self::Chain(value)
    }
}

pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE_NAME)
}

pub fn load_state(data_dir: &Path) -> Result<NodeState, StorageError> {
    let path = state_path(data_dir);
    if !path.exists() {
        return Err(StorageError::NotInitialized(path));
    }
    let raw = fs::read_to_string(path)?;
    let state: NodeState = serde_json::from_str(&raw)?;
    // Validate chain on load.
    let _ = state.blockchain()?;
    Ok(state)
}

pub fn save_state(data_dir: &Path, state: &NodeState) -> Result<(), StorageError> {
    fs::create_dir_all(data_dir)?;
    let path = state_path(data_dir);
    let raw = serde_json::to_string_pretty(state)?;
    fs::write(path, raw)?;
    Ok(())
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
}

pub fn init_state(data_dir: &Path, config: InitConfig) -> Result<NodeState, StorageError> {
    let path = state_path(data_dir);
    if path.exists() {
        return Err(StorageError::AlreadyInitialized(path));
    }

    let certificate = match config.role {
        NodeRole::AuthorizedValidator => Some(NodeCertificate {
            node_id: config.node_id.clone(),
            issuer_ca_id: config.trusted_ca_id.clone(),
            serial: config.cert_serial.clone(),
            not_before: config.cert_not_before,
            not_after: config.cert_not_after,
            ca_signature: format!(
                "CA-SIG:{}:{}:{}",
                config.trusted_ca_id, config.node_id, config.cert_serial
            ),
        }),
        NodeRole::Observer => None,
    };

    let node = NodeIdentity {
        node_id: config.node_id.clone(),
        role: config.role,
        certificate,
    };

    let genesis = make_genesis_block(config.timestamp, &config.node_id);
    let chain = Blockchain::new(config.trusted_ca_id.clone(), genesis)?;

    let state = NodeState {
        trusted_ca_id: config.trusted_ca_id,
        node,
        revocations: RevocationList::new(),
        chain: chain.into_blocks(),
        mempool: Vec::new(),
    };
    save_state(data_dir, &state)?;
    Ok(state)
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
                cert_not_after: 1000,
                timestamp: 100,
            },
        )
        .unwrap();
        assert_eq!(state.chain.len(), 1);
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
            cert_not_after: 1000,
            timestamp: 100,
        };
        init_state(&dir, cfg.clone()).unwrap();
        let err = init_state(&dir, cfg).unwrap_err();
        assert!(matches!(err, StorageError::AlreadyInitialized(_)));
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
                cert_not_after: 1000,
                timestamp: 100,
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
