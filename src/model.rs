use serde::{Deserialize, Serialize};
use std::fmt::{self, Display};

/// Stable placeholder hash (FNV-1a 64-bit) for early development.
///
/// NOTE: This is NOT a cryptographic hash. Replace with a real cryptographic hash
/// function before any network/protocol release.
pub fn placeholder_hash_hex(input: &str) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x00000100000001B3;

    let mut hash = FNV_OFFSET_BASIS;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:016x}")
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

    pub fn payload_for_hash(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.id, self.from, self.to, self.amount, self.nonce, self.signature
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
    pub nonce: u64,
}

impl BlockHeader {
    pub fn payload_for_hash(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.index,
            self.prev_hash,
            self.timestamp,
            self.tx_root,
            self.proposer_node_id,
            self.nonce
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
    /// Placeholder block attestation/signature by proposer node.
    pub proposer_signature: String,
    pub hash: String,
}

impl Block {
    pub fn calculate_hash(header: &BlockHeader) -> String {
        placeholder_hash_hex(&header.payload_for_hash())
    }

    pub fn calculate_tx_root(transactions: &[Transaction]) -> String {
        if transactions.is_empty() {
            return placeholder_hash_hex("EMPTY_TX_ROOT");
        }
        let joined = transactions
            .iter()
            .map(Transaction::payload_for_hash)
            .collect::<Vec<_>>()
            .join(";");
        placeholder_hash_hex(&joined)
    }

    pub fn new(
        header: BlockHeader,
        transactions: Vec<Transaction>,
        proposer_signature: impl Into<String>,
    ) -> Self {
        let hash = Self::calculate_hash(&header);
        Self {
            header,
            transactions,
            proposer_signature: proposer_signature.into(),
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
        }
    }
}

impl std::error::Error for ChainError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_hash_is_deterministic() {
        let a = placeholder_hash_hex("hello");
        let b = placeholder_hash_hex("hello");
        let c = placeholder_hash_hex("hello2");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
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
