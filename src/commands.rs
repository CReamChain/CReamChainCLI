use crate::auth::NodeRole;
use crate::model::{Block, ChainError, Transaction};
use crate::storage::{self, InitConfig, StorageError};
use std::path::Path;

#[derive(Debug)]
pub enum CommandError {
    Storage(StorageError),
    Chain(ChainError),
    InvalidInput(String),
}

pub struct InitArgs {
    pub trusted_ca_id: String,
    pub node_id: String,
    pub role: NodeRole,
    pub cert_serial: String,
    pub cert_not_before: u64,
    pub cert_not_after: u64,
    pub timestamp: u64,
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "{e}"),
            Self::Chain(e) => write!(f, "{e}"),
            Self::InvalidInput(e) => write!(f, "invalid input: {e}"),
        }
    }
}

impl std::error::Error for CommandError {}
impl From<StorageError> for CommandError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}
impl From<ChainError> for CommandError {
    fn from(value: ChainError) -> Self {
        Self::Chain(value)
    }
}

pub fn cmd_init(data_dir: &Path, args: InitArgs) -> Result<String, CommandError> {
    let node_id = args.node_id.clone();
    let state = storage::init_state(
        data_dir,
        InitConfig {
            trusted_ca_id: args.trusted_ca_id,
            node_id: node_id.clone(),
            role: args.role,
            cert_serial: args.cert_serial,
            cert_not_before: args.cert_not_before,
            cert_not_after: args.cert_not_after,
            timestamp: args.timestamp,
        },
    )?;
    Ok(format!(
        "Initialized node '{}' (role: {:?}) at {}. Chain height: {}. CA pubkey: {}",
        node_id,
        state.node.role,
        storage::state_path(data_dir).display(),
        state.chain.len().saturating_sub(1),
        state.trusted_ca_public_key
    ))
}

pub fn cmd_status(data_dir: &Path) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    let chain = state.blockchain()?;
    Ok(format!(
        "Node: {}\nRole: {:?}\nTrusted CA: {}\nTrusted CA pubkey: {}\nNode pubkey: {}\nHeight: {}\nBlocks: {}\nMempool: {}\nTip hash: {}",
        state.node.node_id,
        state.node.role,
        state.trusted_ca_id,
        state.trusted_ca_public_key,
        state.node.public_key.clone().unwrap_or_default(),
        chain.height(),
        chain.blocks().len(),
        state.mempool.len(),
        chain.tip().hash
    ))
}

pub fn cmd_submit_tx(
    data_dir: &Path,
    id: String,
    from: String,
    to: String,
    amount: u64,
    nonce: u64,
    signature: String,
) -> Result<String, CommandError> {
    if id.trim().is_empty() || from.trim().is_empty() || to.trim().is_empty() {
        return Err(CommandError::InvalidInput(
            "id/from/to must not be empty".to_string(),
        ));
    }
    let mut state = storage::load_state(data_dir)?;
    if state.mempool.iter().any(|tx| tx.id == id) {
        return Err(CommandError::InvalidInput(format!(
            "transaction '{}' already exists in mempool",
            id
        )));
    }
    state.mempool.push(Transaction::new(
        id.clone(),
        from,
        to,
        amount,
        nonce,
        signature,
    ));
    storage::save_state(data_dir, &state)?;
    Ok(format!(
        "Transaction '{}' added to mempool (size: {})",
        id,
        state.mempool.len()
    ))
}

pub fn cmd_propose_block(
    data_dir: &Path,
    timestamp: u64,
    nonce: u64,
    allow_empty: bool,
) -> Result<String, CommandError> {
    let mut state = storage::load_state(data_dir)?;
    if state.mempool.is_empty() && !allow_empty {
        return Err(CommandError::InvalidInput(
            "mempool is empty (use --allow-empty to propose an empty block)".to_string(),
        ));
    }

    let mut chain = state.blockchain()?;
    let proposer_name = state.node.node_id.clone();
    let proposer_pub = state
        .node
        .public_key
        .clone()
        .ok_or_else(|| CommandError::InvalidInput("node public key is missing".to_string()))?;

    let header = chain.build_next_block_header(
        timestamp,
        state.node.node_id.clone(),
        proposer_pub,
        &state.mempool,
        nonce,
    );
    let signature = storage::sign_block_header_for_node(data_dir, &state, &header)?;
    let block = Block::new_signed(header, state.mempool.clone(), signature);
    let tx_count = block.transactions.len();

    chain.append_block(block, &state.node, &state.revocations, timestamp)?;
    let new_height = chain.height();
    let tip_hash = chain.tip().hash.clone();
    state.replace_chain(chain);
    state.mempool.clear();
    storage::save_state(data_dir, &state)?;

    Ok(format!(
        "Block proposed by '{}'. Height: {}. Tx included: {}. Tip hash: {}",
        proposer_name, new_height, tx_count, tip_hash
    ))
}

pub fn cmd_verify(data_dir: &Path) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    let chain = state.blockchain()?;
    Ok(format!(
        "Chain is valid. Height: {}. Blocks: {}.",
        chain.height(),
        chain.blocks().len()
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NodeRole;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("creamchain_cmd_{name}_{nanos}"))
    }

    fn init_validator(dir: &Path) {
        cmd_init(
            dir,
            InitArgs {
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
    }

    #[test]
    fn init_status_verify_flow() {
        let dir = temp_dir("flow");
        let msg = cmd_init(
            &dir,
            InitArgs {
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
        assert!(msg.contains("Initialized node 'node-1'"));
        let status = cmd_status(&dir).unwrap();
        assert!(status.contains("Height: 0"));
        assert!(status.contains("Node: node-1"));
        let verify = cmd_verify(&dir).unwrap();
        assert!(verify.contains("Chain is valid"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn submit_and_propose_block() {
        let dir = temp_dir("propose");
        init_validator(&dir);
        cmd_submit_tx(
            &dir,
            "tx1".into(),
            "alice".into(),
            "bob".into(),
            10,
            1,
            "sig".into(),
        )
        .unwrap();
        let out = cmd_propose_block(&dir, 150, 0, false).unwrap();
        assert!(out.contains("Height: 1"));
        let status = cmd_status(&dir).unwrap();
        assert!(status.contains("Height: 1"));
        assert!(status.contains("Mempool: 0"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn observer_cannot_propose() {
        let dir = temp_dir("observer");
        cmd_init(
            &dir,
            InitArgs {
                trusted_ca_id: "local-ca".into(),
                node_id: "node-observer".into(),
                role: NodeRole::Observer,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: 1000,
                timestamp: 100,
            },
        )
        .unwrap();
        let err = cmd_propose_block(&dir, 150, 0, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not authorized") || msg.contains("role") || msg.contains("Missing"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_tx_rejected() {
        let dir = temp_dir("dup");
        init_validator(&dir);
        cmd_submit_tx(&dir, "tx1".into(), "a".into(), "b".into(), 1, 1, "s".into()).unwrap();
        let err = cmd_submit_tx(&dir, "tx1".into(), "a".into(), "b".into(), 1, 2, "s".into())
            .unwrap_err();
        assert!(err.to_string().contains("already exists"));
        let _ = fs::remove_dir_all(dir);
    }
}
