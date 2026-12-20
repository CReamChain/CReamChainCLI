use crate::auth::{NodeCertificate, NodeRole};
use crate::crypto::{
    canonical_payload, sha256_hex, sign_payload_hex, verify_payload_hex, verifying_key_from_hex,
    verifying_key_to_hex,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fmt::{self, Display};

pub fn hash_hex(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

pub fn hash_hex_bytes(input: &[u8]) -> String {
    sha256_hex(input)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub id: String,
    pub from: String,
    pub to: String,
    /// Amount in smallest units.
    pub amount: u64,
    pub nonce: u64,
    /// Ed25519 signature by the key identified by `from`.
    pub signature: String,
}

impl Transaction {
    pub fn new(
        id: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
        amount: u64,
        nonce: u64,
        signature: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            from: from.into(),
            to: to.into(),
            amount,
            nonce,
            signature: signature.into(),
        }
    }

    pub fn serialized_size(&self) -> Result<usize, serde_json::Error> {
        Ok(serde_json::to_vec(self)?.len())
    }

    pub fn payload_for_signing(&self) -> Vec<u8> {
        canonical_payload(
            b"creamchain/transaction-signing/v1",
            &[
                self.id.as_bytes().to_vec(),
                self.from.as_bytes().to_vec(),
                self.to.as_bytes().to_vec(),
                self.amount.to_be_bytes().to_vec(),
                self.nonce.to_be_bytes().to_vec(),
            ],
        )
    }

    pub fn sign(&mut self, signing_key: &SigningKey) {
        self.from = verifying_key_to_hex(&signing_key.verifying_key());
        self.signature = sign_payload_hex(signing_key, &self.payload_for_signing());
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        let public_key = verifying_key_from_hex(&self.from).map_err(|error| error.to_string())?;
        if verifying_key_to_hex(&public_key) != self.from {
            return Err("sender public key must use canonical lowercase hex".into());
        }
        verify_payload_hex(&self.from, &self.payload_for_signing(), &self.signature)
            .map_err(|error| error.to_string())
    }

    pub fn transfer_signing_payload(&self, manifest: &crate::NetworkManifest) -> Vec<u8> {
        canonical_payload(
            b"creamchain/transaction-signing/v2",
            &[
                manifest.network_id.as_bytes().to_vec(),
                manifest.chain_id.as_bytes().to_vec(),
                manifest.genesis_hash.as_bytes().to_vec(),
                self.payload_for_signing(),
            ],
        )
    }

    pub fn sign_transfer(&mut self, manifest: &crate::NetworkManifest, signing_key: &SigningKey) {
        self.from = verifying_key_to_hex(&signing_key.verifying_key());
        self.signature = sign_payload_hex(signing_key, &self.transfer_signing_payload(manifest));
    }

    pub fn verify_transfer_signature(
        &self,
        manifest: &crate::NetworkManifest,
    ) -> Result<(), String> {
        let sender = crate::accounts::account_key(&self.from)?;
        crate::accounts::account_key(&self.to)?;
        let mut signature = [0; 64];
        hex::decode_to_slice(&self.signature, &mut signature).map_err(|error| error.to_string())?;
        sender
            .verify_strict(
                &self.transfer_signing_payload(manifest),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .map_err(|error| error.to_string())
    }

    pub fn payload_for_hash(&self) -> Vec<u8> {
        canonical_payload(
            b"creamchain/transaction/v1",
            &[
                self.id.as_bytes().to_vec(),
                self.from.as_bytes().to_vec(),
                self.to.as_bytes().to_vec(),
                self.amount.to_be_bytes().to_vec(),
                self.nonce.to_be_bytes().to_vec(),
                self.signature.as_bytes().to_vec(),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub index: u64,
    pub prev_hash: String,
    pub timestamp: u64,
    pub tx_root: String,
    pub proposer_node_id: String,
    pub proposer_public_key: String,
    pub nonce: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_allocation_hash: Option<String>,
}

impl BlockHeader {
    pub fn payload_for_hash(&self) -> Vec<u8> {
        let mut fields = vec![
            self.index.to_be_bytes().to_vec(),
            self.prev_hash.as_bytes().to_vec(),
            self.timestamp.to_be_bytes().to_vec(),
            self.tx_root.as_bytes().to_vec(),
            self.proposer_node_id.as_bytes().to_vec(),
            self.proposer_public_key.as_bytes().to_vec(),
            self.nonce.to_be_bytes().to_vec(),
        ];
        if let Some(allocation_hash) = &self.genesis_allocation_hash {
            fields.push(allocation_hash.as_bytes().to_vec());
            return canonical_payload(b"creamchain/account-genesis-header/v1", &fields);
        }
        canonical_payload(b"creamchain/block-header/v1", &fields)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    /// Ed25519 signature (hex) by proposer over header payload bytes.
    pub proposer_signature: String,
    pub proposer_role: NodeRole,
    pub proposer_certificate: Option<NodeCertificate>,
    pub hash: String,
}

impl Block {
    pub fn calculate_hash(header: &BlockHeader) -> String {
        hash_hex_bytes(&header.payload_for_hash())
    }

    pub fn calculate_tx_root(transactions: &[Transaction]) -> String {
        let payloads = transactions
            .iter()
            .map(Transaction::payload_for_hash)
            .collect::<Vec<_>>();
        sha256_hex(&canonical_payload(b"creamchain/tx-root/v1", &payloads))
    }

    pub fn signing_payload(header: &BlockHeader) -> Vec<u8> {
        header.payload_for_hash()
    }

    pub fn new_signed(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        proposer_signature: impl Into<String>,
    ) -> Self {
        Self::new_signed_with_proposer(
            header,
            transactions,
            proposer_signature,
            NodeRole::AuthorizedValidator,
            None,
        )
    }

    pub fn new_signed_with_proposer(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        proposer_signature: impl Into<String>,
        proposer_role: NodeRole,
        proposer_certificate: Option<NodeCertificate>,
    ) -> Self {
        let hash = Self::calculate_hash(&header);
        Self {
            header,
            transactions,
            proposer_signature: proposer_signature.into(),
            proposer_role,
            proposer_certificate,
            hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    EmptyChain,
    InvalidGenesisIndex,
    InvalidGenesisPrevHash,
    InvalidBlockIndex { expected: u64, actual: u64 },
    InvalidPrevHash { index: u64 },
    InvalidHash { index: u64 },
    InvalidTxRoot { index: u64 },
    UnauthorizedProposer { node_id: String, reason: String },
    MissingProposerSignature { index: u64 },
    InvalidBlockSignature { index: u64, reason: String },
    InvalidManifest(String),
    MissingProposerCertificate { index: u64 },
    InvalidTransactionSignature { id: String, reason: String },
    InvalidTransfer { id: String, reason: String },
}

impl Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => write!(f, "blockchain is empty"),
            Self::InvalidGenesisIndex => write!(f, "genesis block index must be 0"),
            Self::InvalidGenesisPrevHash => write!(f, "genesis prev_hash must be 'GENESIS'"),
            Self::InvalidBlockIndex { expected, actual } => {
                write!(f, "invalid block index: expected {expected}, got {actual}")
            }
            Self::InvalidPrevHash { index } => write!(f, "invalid prev_hash at block {index}"),
            Self::InvalidHash { index } => write!(f, "invalid block hash at block {index}"),
            Self::InvalidTxRoot { index } => write!(f, "invalid tx_root at block {index}"),
            Self::UnauthorizedProposer { node_id, reason } => {
                write!(f, "proposer '{node_id}' is not authorized: {reason}")
            }
            Self::MissingProposerSignature { index } => {
                write!(f, "missing proposer signature at block {index}")
            }
            Self::InvalidBlockSignature { index, reason } => {
                write!(f, "invalid block signature at block {index}: {reason}")
            }
            Self::InvalidManifest(reason) => write!(f, "invalid network manifest: {reason}"),
            Self::MissingProposerCertificate { index } => {
                write!(f, "missing proposer certificate at block {index}")
            }
            Self::InvalidTransfer { id, reason } => write!(f, "invalid transfer '{id}': {reason}"),
            Self::InvalidTransactionSignature { id, reason } => {
                write!(f, "invalid transaction signature for '{id}': {reason}")
            }
        }
    }
}

impl std::error::Error for ChainError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_deterministic() {
        let a = hash_hex("hello");
        let b = hash_hex("hello");
        let c = hash_hex("hello2");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn signed_transaction_verifies_and_tampering_is_detected() {
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "recipient", 10, 1, "");
        tx.sign(&signer);
        assert!(tx.verify_signature().is_ok());

        tx.amount += 1;
        assert!(tx.verify_signature().is_err());

        tx.amount -= 1;
        let other_signer = crate::crypto::generate_signing_key().unwrap();
        tx.from = verifying_key_to_hex(&other_signer.verifying_key());
        assert!(tx.verify_signature().is_err());
    }

    #[test]
    fn serialized_size_counts_json_escaping() {
        let plain = Transaction::new("id", "from", "to", 1, 1, "sig");
        let escaped = Transaction::new("id", "from", "\n".repeat(10), 1, 1, "sig");
        assert!(escaped.serialized_size().unwrap() > plain.serialized_size().unwrap());
    }

    #[test]
    fn transaction_hash_commits_to_signature() {
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx1", "", "recipient", 10, 1, "");
        tx.sign(&signer);
        let hash_before = tx.payload_for_hash();
        tx.signature = "00".repeat(64);
        assert_ne!(hash_before, tx.payload_for_hash());
    }

    #[test]
    fn tx_root_changes_when_transactions_change() {
        let signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx1 = Transaction::new("t1", "", "bob", 10, 1, "");
        tx1.sign(&signer);
        let mut tx2 = Transaction::new("t2", "", "carol", 5, 2, "");
        tx2.sign(&signer);
        let root_a = Block::calculate_tx_root(&[tx1.clone(), tx2.clone()]);
        let root_b = Block::calculate_tx_root(&[tx1, tx2]);
        let root_c = Block::calculate_tx_root(&[]);
        assert_eq!(root_a, root_b);
        assert_ne!(root_a, root_c);
    }
}
