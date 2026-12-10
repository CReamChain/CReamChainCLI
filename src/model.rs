use crate::auth::{NodeCertificate, NodeRole};
use crate::crypto::{canonical_payload, sha256_hex};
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
    /// Placeholder signature field (not cryptographically verified yet).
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
}

impl BlockHeader {
    pub fn payload_for_hash(&self) -> Vec<u8> {
        canonical_payload(
            b"creamchain/block-header/v1",
            &[
                self.index.to_be_bytes().to_vec(),
                self.prev_hash.as_bytes().to_vec(),
                self.timestamp.to_be_bytes().to_vec(),
                self.tx_root.as_bytes().to_vec(),
                self.proposer_node_id.as_bytes().to_vec(),
                self.proposer_public_key.as_bytes().to_vec(),
                self.nonce.to_be_bytes().to_vec(),
            ],
        )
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
    fn tx_root_changes_when_transactions_change() {
        let tx1 = Transaction::new("t1", "alice", "bob", 10, 1, "sig");
        let tx2 = Transaction::new("t2", "alice", "carol", 5, 2, "sig");
        let root_a = Block::calculate_tx_root(&[tx1.clone(), tx2.clone()]);
        let root_b = Block::calculate_tx_root(&[tx1, tx2]);
        let root_c = Block::calculate_tx_root(&[]);
        assert_eq!(root_a, root_b);
        assert_ne!(root_a, root_c);
    }
}
