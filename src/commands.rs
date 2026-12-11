use crate::auth::NodeRole;
use crate::model::{Block, ChainError, Transaction};
use crate::network::PeerTransport;
use crate::storage::{self, InitConfig, StorageError};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub enum CommandError {
    Storage(StorageError),
    Chain(ChainError),
    InvalidInput(String),
}

pub struct InitArgs {
    pub trusted_ca_id: String,
    pub trusted_ca_public_key: Option<String>,
    pub trusted_ca_public_key_file: Option<std::path::PathBuf>,
    pub node_certificate_file: Option<std::path::PathBuf>,
    pub revocation_list_file: Option<std::path::PathBuf>,
    pub provision_local_ca: bool,
    pub node_id: String,
    pub role: NodeRole,
    pub cert_serial: String,
    pub cert_not_before: u64,
    pub cert_not_after: u64,
    pub timestamp: u64,
    pub network_id: String,
    pub chain_id: String,
}

pub struct SubmitTxArgs {
    pub id: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub nonce: u64,
    pub signature: String,
    pub broadcast: Option<PeerTransport>,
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

fn current_unix_time() -> Result<u64, CommandError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| {
            CommandError::InvalidInput(format!("system clock is before Unix epoch: {error}"))
        })?
        .as_secs())
}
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
    cmd_init_with_allocations(data_dir, args, None)
}

pub fn cmd_init_with_allocations(
    data_dir: &Path,
    args: InitArgs,
    allocations_file: Option<&Path>,
) -> Result<String, CommandError> {
    use std::io::Read;

    let allocations = allocations_file
        .map(|path| {
            const MAX_BYTES: u64 = 128 * 1024;
            let mut raw = Vec::new();
            std::fs::File::open(path)
                .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut raw))
                .map_err(StorageError::Io)?;
            if raw.len() as u64 > MAX_BYTES {
                return Err(CommandError::InvalidInput(
                    "allocation file exceeds 128 KiB".into(),
                ));
            }
            serde_json::from_slice(&raw).map_err(|error| StorageError::Json(error).into())
        })
        .transpose()?;
    if args.role == NodeRole::AuthorizedValidator
        && !args.provision_local_ca
        && args.node_certificate_file.is_none()
    {
        return Err(CommandError::InvalidInput(
            "--node-certificate-file is required for validators".into(),
        ));
    }
    if args.role == NodeRole::Observer && args.node_certificate_file.is_some() {
        return Err(CommandError::InvalidInput(
            "--node-certificate-file is not valid for observers".into(),
        ));
    }
    if !args.provision_local_ca && args.revocation_list_file.is_none() {
        return Err(CommandError::InvalidInput(
            "--revocation-list-file is required unless --provision-local-ca is set".into(),
        ));
    }
    if args.provision_local_ca
        && (args.trusted_ca_public_key.is_some()
            || args.trusted_ca_public_key_file.is_some()
            || args.node_certificate_file.is_some()
            || args.revocation_list_file.is_some())
    {
        return Err(CommandError::InvalidInput(
            "local CA provisioning conflicts with external certificate material".into(),
        ));
    }
    if !args.provision_local_ca
        && args.trusted_ca_public_key.is_none()
        && args.trusted_ca_public_key_file.is_none()
    {
        return Err(CommandError::InvalidInput(
            "--trusted-ca-public-key or --trusted-ca-public-key-file is required unless --provision-local-ca is set".into(),
        ));
    }
    let trusted_ca_public_key = args
        .trusted_ca_public_key_file
        .map(|path| std::fs::read_to_string(path).map(|raw| raw.trim().to_string()))
        .transpose()
        .map_err(StorageError::Io)?
        .or(args.trusted_ca_public_key);
    let node_id = args.node_id.clone();
    let node_certificate = args
        .node_certificate_file
        .map(|path| {
            std::fs::read_to_string(path)
                .map_err(StorageError::Io)
                .and_then(|raw| serde_json::from_str(&raw).map_err(StorageError::Json))
        })
        .transpose()?;
    let revocations = args
        .revocation_list_file
        .map(|path| {
            std::fs::read_to_string(path)
                .map_err(StorageError::Io)
                .and_then(|raw| serde_json::from_str(&raw).map_err(StorageError::Json))
        })
        .transpose()?;
    let state = storage::init_state_with_allocations(
        data_dir,
        InitConfig {
            trusted_ca_id: args.trusted_ca_id,
            trusted_ca_public_key,
            node_id: node_id.clone(),
            node_certificate,
            revocations,
            provision_local_ca: args.provision_local_ca,
            role: args.role,
            cert_serial: args.cert_serial,
            cert_not_before: args.cert_not_before,
            cert_not_after: args.cert_not_after,
            timestamp: args.timestamp,
            network_id: args.network_id,
            chain_id: args.chain_id,
        },
        allocations,
    )?;
    Ok(format!(
        "Initialized node '{}' (role: {:?}) at {}. Chain height: {}. CA pubkey: {}",
        node_id,
        state.node.role,
        storage::state_path(data_dir).display(),
        state.chain.len().saturating_sub(1),
        state.manifest.trusted_ca_public_key
    ))
}

pub fn cmd_status(data_dir: &Path) -> Result<String, CommandError> {
    let state = storage::load_state(data_dir)?;
    let chain = state.blockchain()?;
    Ok(format!(
        "Node: {}\nRole: {:?}\nTrusted CA: {}\nTrusted CA pubkey: {}\nNode pubkey: {}\nHeight: {}\nBlocks: {}\nMempool: {}\nPeers: {}\nTip hash: {}",
        state.node.node_id,
        state.node.role,
        state.manifest.trusted_ca_id,
        state.manifest.trusted_ca_public_key,
        state.node.public_key.clone().unwrap_or_default(),
        chain.height(),
        chain.blocks().len(),
        state.mempool.len(),
        state.peers.len(),
        chain.tip().hash
    ))
}

pub fn cmd_submit_tx(data_dir: &Path, args: SubmitTxArgs) -> Result<String, CommandError> {
    if args.id.trim().is_empty() || args.from.trim().is_empty() || args.to.trim().is_empty() {
        return Err(CommandError::InvalidInput(
            "id/from/to must not be empty".to_string(),
        ));
    }
    let tx = Transaction::new(
        args.id.clone(),
        args.from,
        args.to,
        args.amount,
        args.nonce,
        args.signature,
    );
    storage::validate_mempool_limits(std::slice::from_ref(&tx))
        .map_err(CommandError::InvalidInput)?;
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    if state.mempool.iter().any(|existing| existing.id == tx.id) {
        return Err(CommandError::InvalidInput(format!(
            "transaction '{}' already exists in mempool",
            tx.id
        )));
    }
    state.validate_pending_addition(&tx)?;
    storage::validate_mempool_addition(&state.mempool, &tx).map_err(CommandError::InvalidInput)?;
    state.mempool.push(tx.clone());
    storage::save_state_unlocked(data_dir, &state)?;
    drop(_lock);
    let mut msg = format!(
        "Transaction '{}' added to mempool (size: {})",
        args.id,
        state.mempool.len()
    );
    if let Some(transport) = args.broadcast {
        let b = crate::network::cmd_broadcast_tx(data_dir, tx, &transport)?;
        msg.push_str(&format!("\n{b}"));
    }
    Ok(msg)
}

pub fn cmd_propose_block(
    data_dir: &Path,
    timestamp: u64,
    nonce: u64,
    allow_empty: bool,
    broadcast: Option<PeerTransport>,
) -> Result<String, CommandError> {
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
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

    let empty_block = Block::new_signed_with_proposer(
        chain.build_next_block_header(
            timestamp,
            proposer_name.clone(),
            proposer_pub.clone(),
            &[],
            nonce,
        ),
        Vec::new(),
        "0".repeat(128),
        state.node.role,
        state.node.certificate.clone(),
    );
    let mut bytes = crate::limits::block_size(&empty_block).map_err(CommandError::InvalidInput)?;
    let mut count = 0;
    for tx in state
        .mempool
        .iter()
        .take(crate::limits::MAX_BLOCK_TRANSACTIONS)
    {
        bytes += crate::limits::transaction_size(tx).map_err(CommandError::InvalidInput)?
            + usize::from(count > 0);
        if bytes > crate::limits::MAX_BLOCK_BYTES {
            break;
        }
        count += 1;
    }
    if count == 0 && !state.mempool.is_empty() {
        return Err(CommandError::InvalidInput(
            "next transaction does not fit in a block".into(),
        ));
    }
    let transactions = state.mempool[..count].to_vec();
    let header = chain.build_next_block_header(
        timestamp,
        proposer_name.clone(),
        proposer_pub,
        &transactions,
        nonce,
    );
    let signature = storage::sign_block_header_for_node(data_dir, &state, &header)?;
    let block = Block::new_signed_with_proposer(
        header,
        transactions,
        signature,
        state.node.role,
        state.node.certificate.clone(),
    );
    let tx_count = block.transactions.len();
    let block_for_broadcast = block.clone();

    chain.append_block(block, &state.node, &state.revocations, current_unix_time()?)?;
    let new_height = chain.height();
    let tip_hash = chain.tip().hash.clone();
    state.mempool.drain(..tx_count);
    state.replace_chain(chain);
    storage::save_state_unlocked(data_dir, &state)?;
    drop(_lock);

    let mut msg = format!(
        "Block proposed by '{}'. Height: {}. Tx included: {}. Tip hash: {}",
        proposer_name, new_height, tx_count, tip_hash
    );
    if let Some(transport) = broadcast {
        let b = crate::network::cmd_broadcast_block(data_dir, block_for_broadcast, &transport)?;
        msg.push_str(&format!("\n{b}"));
    }
    Ok(msg)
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

pub fn cmd_peer_add(data_dir: &Path, addr: String) -> Result<String, CommandError> {
    crate::network::cmd_peer_add(data_dir, addr)
}

pub fn cmd_peers(data_dir: &Path) -> Result<String, CommandError> {
    crate::network::cmd_peers_list(data_dir)
}

pub fn cmd_sync(
    data_dir: &Path,
    peer: &str,
    transport: &crate::network::PeerTransport,
    expected_name: Option<&str>,
) -> Result<String, CommandError> {
    crate::network::cmd_sync(data_dir, peer, transport, expected_name)
}

pub fn cmd_serve(
    data_dir: &Path,
    listen: &str,
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> Result<String, CommandError> {
    let config = crate::tls::server_config(ca, cert, key)
        .map_err(|e| CommandError::InvalidInput(format!("TLS configuration: {e}")))?;
    crate::network::serve(data_dir, listen, config)
}

pub struct CaServeArgs<'a> {
    pub revocation_list_file: &'a Path,
    pub listen: &'a str,
    pub trusted_ca_id: &'a str,
    pub trusted_ca_public_key: &'a str,
    pub network_id: &'a str,
    pub chain_id: &'a str,
}

fn load_ca_revocations(args: &CaServeArgs<'_>) -> Result<crate::RevocationList, CommandError> {
    use std::io::Read;
    let max_bytes = crate::network::MAX_JSON_LINE_BYTES;
    let mut raw = Vec::new();
    std::fs::File::open(args.revocation_list_file)
        .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut raw))
        .map_err(StorageError::Io)?;
    if raw.len() > max_bytes {
        return Err(CommandError::InvalidInput(
            "revocation list file exceeds configured byte limit".into(),
        ));
    }
    let revocations: crate::RevocationList =
        serde_json::from_slice(&raw).map_err(StorageError::Json)?;
    revocations
        .verify(
            args.trusted_ca_id,
            args.trusted_ca_public_key,
            args.network_id,
            args.chain_id,
        )
        .map_err(CommandError::InvalidInput)?;
    Ok(revocations)
}

pub fn cmd_ca_serve(
    args: CaServeArgs<'_>,
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> Result<String, CommandError> {
    let revocations = load_ca_revocations(&args)?;
    let config = crate::tls::server_config(ca, cert, key)
        .map_err(|e| CommandError::InvalidInput(format!("TLS configuration: {e}")))?;
    crate::network::serve_ca(args.listen, config, revocations)
}

pub fn cmd_refresh_revocations(
    data_dir: &Path,
    addr: &str,
    config: std::sync::Arc<rustls::ClientConfig>,
    expected_name: Option<&str>,
) -> Result<String, CommandError> {
    let remote = crate::network::fetch_revocations(addr, config, expected_name)?;
    apply_revocations(data_dir, remote)
}

fn apply_revocations(
    data_dir: &Path,
    remote: crate::RevocationList,
) -> Result<String, CommandError> {
    let _lock = storage::StateLock::acquire(data_dir)?;
    let mut state = storage::load_state_unlocked(data_dir)?;
    remote
        .verify(
            &state.manifest.trusted_ca_id,
            &state.manifest.trusted_ca_public_key,
            &state.manifest.network_id,
            &state.manifest.chain_id,
        )
        .map_err(CommandError::InvalidInput)?;
    if !remote.is_successor_of(&state.revocations) {
        return Err(CommandError::InvalidInput(
            "CA revocation list is not a successor of local list".into(),
        ));
    }
    if remote == state.revocations {
        return Ok(format!(
            "Revocations already at sequence {}",
            remote.sequence
        ));
    }
    state.blockchain()?.validate_authorized(&remote)?;
    state.revocations = remote;
    storage::save_state_unlocked(data_dir, &state)?;
    Ok(format!(
        "Revocations refreshed to sequence {}",
        state.revocations.sequence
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
        cmd_init(dir, validator_args()).unwrap();
    }

    fn validator_args() -> InitArgs {
        InitArgs {
            trusted_ca_id: "local-ca".into(),
            trusted_ca_public_key: None,
            trusted_ca_public_key_file: None,
            node_certificate_file: None,
            revocation_list_file: None,
            provision_local_ca: true,
            node_id: "node-1".into(),
            role: NodeRole::AuthorizedValidator,
            cert_serial: "s1".into(),
            cert_not_before: 0,
            cert_not_after: u64::MAX,
            timestamp: 100,
            network_id: "creamchain-local".into(),
            chain_id: "creamchain-main".into(),
        }
    }

    #[test]
    fn allocated_devnet_persists_confirmed_transfers() {
        let dir = temp_dir("account-devnet");
        fs::create_dir_all(&dir).unwrap();
        let sender_key = crate::crypto::generate_signing_key().unwrap();
        let recipient_key = crate::crypto::generate_signing_key().unwrap();
        let sender = crate::crypto::verifying_key_to_hex(&sender_key.verifying_key());
        let recipient = crate::crypto::verifying_key_to_hex(&recipient_key.verifying_key());
        let allocations = dir.join("allocations.json");
        fs::write(
            &allocations,
            serde_json::to_vec(&[crate::Allocation {
                account: sender.clone(),
                amount: 100,
            }])
            .unwrap(),
        )
        .unwrap();
        cmd_init_with_allocations(&dir, validator_args(), Some(&allocations)).unwrap();
        let manifest = storage::load_state(&dir).unwrap().manifest;
        let submit = |id, amount, nonce| {
            let mut tx = Transaction::new(id, "", &recipient, amount, nonce, "");
            tx.sign_transfer(&manifest, &sender_key);
            cmd_submit_tx(
                &dir,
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
        };
        assert!(
            submit("too-much", 101, 1)
                .unwrap_err()
                .to_string()
                .contains("insufficient funds")
        );
        assert!(
            submit("nonce-gap", 40, 2)
                .unwrap_err()
                .to_string()
                .contains("expected sender nonce 1")
        );
        submit("transfer", 40, 1).unwrap();
        assert!(
            submit("pending", 40, 1)
                .unwrap_err()
                .to_string()
                .contains("pending transfer")
        );
        let pending = storage::load_state(&dir).unwrap();
        assert_eq!(pending.mempool.len(), 1);
        assert_eq!(
            pending
                .blockchain()
                .unwrap()
                .account(&sender)
                .unwrap()
                .balance,
            100
        );
        cmd_propose_block(&dir, 150, 0, false, None).unwrap();
        let confirmed = storage::load_state(&dir).unwrap();
        assert!(confirmed.mempool.is_empty());
        let chain = confirmed.blockchain().unwrap();
        assert_eq!(
            chain.account(&sender),
            Some(crate::Account {
                balance: 60,
                last_nonce: 1
            })
        );
        assert_eq!(
            chain.account(&recipient),
            Some(crate::Account {
                balance: 40,
                last_nonce: 0
            })
        );
        assert!(
            submit("transfer", 40, 1)
                .unwrap_err()
                .to_string()
                .contains("already confirmed")
        );
    }

    #[test]
    fn refresh_only_persists_valid_append_only_lists_that_preserve_history() {
        use crate::RevocationRecord;
        let dir = temp_dir("refresh");
        init_validator(&dir);
        cmd_propose_block(&dir, 150, 0, true, None).unwrap();
        let before = storage::load_state(&dir).unwrap();
        let key = crate::crypto::signing_key_from_hex(
            &fs::read_to_string(storage::ca_key_path(&dir)).unwrap(),
        )
        .unwrap();
        let sign = |list: &mut crate::RevocationList, network: &str| {
            list.sign(
                &before.manifest.trusted_ca_id,
                network,
                &before.manifest.chain_id,
                &key,
            );
        };
        let record = |serial: &str| RevocationRecord {
            serial: serial.into(),
            revoked_at: 150,
            effective_at_height: 1,
            reason: "test".into(),
        };
        let path = storage::state_path(&dir);
        let original = fs::read(&path).unwrap();
        let mut next = before.revocations.clone();
        next.revoke(record("other")).unwrap();
        assert!(
            apply_revocations(&dir, next.clone())
                .unwrap_err()
                .to_string()
                .contains("signature")
        );
        sign(&mut next, "other-network");
        assert!(
            apply_revocations(&dir, next.clone())
                .unwrap_err()
                .to_string()
                .contains("signature")
        );
        assert_eq!(fs::read(&path).unwrap(), original);

        sign(&mut next, &before.manifest.network_id);
        assert!(
            apply_revocations(&dir, next.clone())
                .unwrap()
                .contains("sequence 1")
        );
        let mut expected = before.clone();
        expected.revocations = next.clone();
        assert_eq!(storage::load_state(&dir).unwrap(), expected);
        let updated = fs::read(&path).unwrap();
        assert!(
            apply_revocations(&dir, next.clone())
                .unwrap()
                .contains("already")
        );

        let mut conflicting = before.revocations.clone();
        conflicting.revoke(record("different")).unwrap();
        conflicting.revoke(record("also-different")).unwrap();
        sign(&mut conflicting, &before.manifest.network_id);
        for stale in [before.revocations.clone(), conflicting] {
            assert!(
                apply_revocations(&dir, stale)
                    .unwrap_err()
                    .to_string()
                    .contains("not a successor")
            );
        }
        next.revoke(record("s1")).unwrap();
        sign(&mut next, &before.manifest.network_id);
        assert!(matches!(
            apply_revocations(&dir, next),
            Err(CommandError::Chain(ChainError::UnauthorizedProposer { .. }))
        ));
        assert_eq!(fs::read(&path).unwrap(), updated);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn ca_publisher_loads_only_a_verified_bounded_file() {
        let dir = temp_dir("ca_publish");
        fs::create_dir(&dir).unwrap();
        let key = crate::crypto::generate_signing_key().unwrap();
        let public = crate::crypto::verifying_key_to_hex(&key.verifying_key());
        let path = dir.join("revocations.json");
        let args = CaServeArgs {
            revocation_list_file: &path,
            listen: "127.0.0.1:0",
            trusted_ca_id: "ca",
            trusted_ca_public_key: &public,
            network_id: "network",
            chain_id: "chain",
        };
        let mut list = crate::RevocationList::new();
        list.sign("ca", "wrong-network", "chain", &key);
        fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        assert!(load_ca_revocations(&args).is_err());
        list.sign("ca", "network", "chain", &key);
        fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        assert_eq!(load_ca_revocations(&args).unwrap(), list);
        fs::write(&path, vec![b' '; crate::network::MAX_JSON_LINE_BYTES + 1]).unwrap();
        assert!(
            load_ca_revocations(&args)
                .unwrap_err()
                .to_string()
                .contains("byte limit")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_requires_explicit_ca_provisioning_or_external_material() {
        let dir = temp_dir("init_requires_provisioning");
        let error = cmd_init(
            &dir,
            InitArgs {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                trusted_ca_public_key_file: None,
                node_certificate_file: None,
                revocation_list_file: None,
                provision_local_ca: false,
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
        .unwrap_err();
        assert!(error.to_string().contains("--node-certificate-file"));
        assert!(!storage::ca_key_path(&dir).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_status_verify_flow() {
        let dir = temp_dir("flow");
        let msg = cmd_init(
            &dir,
            InitArgs {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                trusted_ca_public_key_file: None,
                node_certificate_file: None,
                revocation_list_file: None,
                provision_local_ca: true,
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
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "bob", 10, 1, "");
        tx.sign(&signer);
        cmd_submit_tx(
            &dir,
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
        let out = cmd_propose_block(&dir, 150, 0, false, None).unwrap();
        assert!(out.contains("Height: 1"));
        let status = cmd_status(&dir).unwrap();
        assert!(status.contains("Height: 1"));
        assert!(status.contains("Mempool: 0"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn submit_rejects_oversized_transaction_without_mutation() {
        let dir = temp_dir("oversized_submit");
        init_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut transaction = Transaction::new(
            "tx-large",
            "",
            "x".repeat(storage::MAX_TRANSACTION_BYTES),
            1,
            1,
            "",
        );
        transaction.sign(&signer);
        let error = cmd_submit_tx(
            &dir,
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
        .unwrap_err();
        assert!(error.to_string().contains("configured size limit"));
        assert!(storage::load_state(&dir).unwrap().mempool.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn submit_rejects_invalid_signature() {
        let dir = temp_dir("invalid_signature");
        init_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx-invalid", "", "bob", 10, 1, "");
        tx.sign(&signer);
        tx.amount += 1;
        let error = cmd_submit_tx(
            &dir,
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
        .unwrap_err();
        assert!(error.to_string().contains("invalid transaction signature"));
        let state = storage::load_state(&dir).unwrap();
        assert!(state.mempool.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn observer_cannot_propose() {
        let dir = temp_dir("observer");
        cmd_init(
            &dir,
            InitArgs {
                trusted_ca_id: "local-ca".into(),
                trusted_ca_public_key: None,
                trusted_ca_public_key_file: None,
                node_certificate_file: None,
                revocation_list_file: None,
                provision_local_ca: true,
                node_id: "node-observer".into(),
                role: NodeRole::Observer,
                cert_serial: "s1".into(),
                cert_not_before: 0,
                cert_not_after: u64::MAX,
                timestamp: 100,
                network_id: "creamchain-local".into(),
                chain_id: "creamchain-main".into(),
            },
        )
        .unwrap();
        let err = cmd_propose_block(&dir, 150, 0, true, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not authorized") || msg.contains("role") || msg.contains("Missing"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_tx_rejected() {
        let dir = temp_dir("dup");
        init_validator(&dir);
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "b", 1, 1, "");
        tx.sign(&signer);
        cmd_submit_tx(
            &dir,
            SubmitTxArgs {
                id: tx.id.clone(),
                from: tx.from.clone(),
                to: tx.to.clone(),
                amount: tx.amount,
                nonce: tx.nonce,
                signature: tx.signature.clone(),
                broadcast: None,
            },
        )
        .unwrap();
        let mut tx_second = Transaction::new("tx1", tx.from.clone(), "b", 1, 2, "");
        tx_second.sign(&signer);
        let err = cmd_submit_tx(
            &dir,
            SubmitTxArgs {
                id: tx_second.id,
                from: tx_second.from,
                to: tx_second.to,
                amount: tx_second.amount,
                nonce: tx_second.nonce,
                signature: tx_second.signature,
                broadcast: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("already exists"));
        let _ = fs::remove_dir_all(dir);
    }
}
