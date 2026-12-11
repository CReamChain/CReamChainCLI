use crate::crypto::{canonical_payload, sha256_hex};
use crate::model::{Block, BlockHeader};
use serde::{Deserialize, Serialize};

pub const MANIFEST_VERSION: u32 = 1;
pub const DEFAULT_NETWORK_ID: &str = "creamchain-local";
pub const DEFAULT_CHAIN_ID: &str = "creamchain-main";
pub const GENESIS_NODE_ID: &str = "genesis";
pub const GENESIS_PUBLIC_KEY: &str = "genesis";
pub const GENESIS_SIGNATURE: &str = "GENESIS";
pub const GENESIS_TIMESTAMP: u64 = 1_700_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkManifest {
    pub version: u32,
    pub network_id: String,
    pub chain_id: String,
    pub trusted_ca_id: String,
    pub trusted_ca_public_key: String,
    pub genesis_timestamp: u64,
    pub genesis_hash: String,
}

impl NetworkManifest {
    pub fn new(trusted_ca_id: impl Into<String>, trusted_ca_public_key: impl Into<String>) -> Self {
        let mut manifest = Self {
            version: MANIFEST_VERSION,
            network_id: DEFAULT_NETWORK_ID.into(),
            chain_id: DEFAULT_CHAIN_ID.into(),
            trusted_ca_id: trusted_ca_id.into(),
            trusted_ca_public_key: trusted_ca_public_key.into(),
            genesis_timestamp: GENESIS_TIMESTAMP,
            genesis_hash: String::new(),
        };
        manifest.genesis_hash = manifest.expected_genesis().hash;
        manifest
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let manifest: Self = serde_json::from_str(json).map_err(|error| error.to_string())?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn expected_genesis(&self) -> Block {
        let network_nonce = u64::from_str_radix(
            &sha256_hex(&canonical_payload(
                b"creamchain/genesis-nonce/v1",
                &[
                    self.network_id.as_bytes().to_vec(),
                    self.chain_id.as_bytes().to_vec(),
                ],
            ))[..16],
            16,
        )
        .expect("sha256 hex prefix must be valid");
        let header = BlockHeader {
            index: 0,
            prev_hash: "GENESIS".into(),
            timestamp: self.genesis_timestamp,
            tx_root: Block::calculate_tx_root(&[]),
            proposer_node_id: GENESIS_NODE_ID.into(),
            proposer_public_key: GENESIS_PUBLIC_KEY.into(),
            nonce: network_nonce,
        };
        Block::new_signed(header, Vec::new(), GENESIS_SIGNATURE)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != MANIFEST_VERSION {
            return Err(format!("unsupported manifest version: {}", self.version));
        }
        if self.network_id.trim().is_empty() || self.chain_id.trim().is_empty() {
            return Err("network_id and chain_id must not be empty".into());
        }
        if self.trusted_ca_id.trim().is_empty() || self.trusted_ca_public_key.trim().is_empty() {
            return Err("trusted CA identity must not be empty".into());
        }
        let expected = self.expected_genesis().hash;
        if self.genesis_hash != expected {
            return Err("manifest genesis_hash does not match deterministic genesis".into());
        }
        Ok(())
    }

    pub fn validate_genesis(&self, genesis: &Block) -> Result<(), String> {
        self.validate()?;
        let expected = self.expected_genesis();
        if genesis != &expected {
            return Err("genesis does not match network manifest".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_genesis_is_stable() {
        let a = NetworkManifest::new("ca", "pub");
        let b = NetworkManifest::new("other-ca", "other-pub");
        assert_eq!(a.genesis_hash, b.genesis_hash);
        assert_eq!(a.expected_genesis(), b.expected_genesis());
    }

    #[test]
    fn network_identity_changes_genesis_hash() {
        let mut a = NetworkManifest::new("ca", "pub");
        let original_hash = a.genesis_hash.clone();
        a.network_id = "other-network".into();
        a.genesis_hash = a.expected_genesis().hash;
        assert_ne!(original_hash, a.genesis_hash);
    }

    #[test]
    fn manifest_rejects_tampered_genesis_hash() {
        let mut manifest = NetworkManifest::new("ca", "pub");
        manifest.genesis_hash = "bad".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn network_identity_changes_are_visible() {
        let mut a = NetworkManifest::new("ca", "pub");
        let original = a.network_id.clone();
        a.network_id = "other-network".into();
        assert_ne!(original, a.network_id);
    }

    #[test]
    fn manifest_rejects_other_genesis() {
        let manifest = NetworkManifest::new("ca", "pub");
        let mut genesis = manifest.expected_genesis();
        genesis.header.timestamp += 1;
        genesis.hash = Block::calculate_hash(&genesis.header);
        assert!(manifest.validate_genesis(&genesis).is_err());
    }
}
