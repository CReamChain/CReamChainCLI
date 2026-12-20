use crate::auth::{BlockAuthorizationContext, NodeIdentity, RevocationList, can_sign_blocks};
use crate::crypto::verify_payload_hex;
use crate::limits;
use crate::manifest::{GENESIS_NODE_ID, GENESIS_PUBLIC_KEY, GENESIS_SIGNATURE};
use crate::model::{Block, BlockHeader, ChainError, Transaction};

#[derive(Debug, Clone)]
pub struct Blockchain {
    trusted_ca_id: String,
    trusted_ca_public_key: String,
    network_id: String,
    chain_id: String,
    blocks: Vec<Block>,
    accounts: Option<(crate::NetworkManifest, crate::accounts::Accounts)>,
}

impl Blockchain {
    pub fn new(
        trusted_ca_id: impl Into<String>,
        trusted_ca_public_key: impl Into<String>,
        network_id: impl Into<String>,
        chain_id: impl Into<String>,
        genesis: Block,
    ) -> Result<Self, ChainError> {
        Self::from_blocks(
            trusted_ca_id,
            trusted_ca_public_key,
            network_id,
            chain_id,
            vec![genesis],
        )
    }

    pub fn from_blocks(
        trusted_ca_id: impl Into<String>,
        trusted_ca_public_key: impl Into<String>,
        network_id: impl Into<String>,
        chain_id: impl Into<String>,
        blocks: Vec<Block>,
    ) -> Result<Self, ChainError> {
        let chain = Self {
            trusted_ca_id: trusted_ca_id.into(),
            trusted_ca_public_key: trusted_ca_public_key.into(),
            network_id: network_id.into(),
            chain_id: chain_id.into(),
            blocks,
            accounts: None,
        };
        chain.validate_basic()?;
        Ok(chain)
    }

    pub fn from_manifest(
        manifest: &crate::NetworkManifest,
        blocks: Vec<Block>,
    ) -> Result<Self, ChainError> {
        manifest
            .validate_genesis(blocks.first().ok_or(ChainError::EmptyChain)?)
            .map_err(ChainError::InvalidManifest)?;
        let mut chain = Self {
            trusted_ca_id: manifest.trusted_ca_id.clone(),
            trusted_ca_public_key: manifest.trusted_ca_public_key.clone(),
            network_id: manifest.network_id.clone(),
            chain_id: manifest.chain_id.clone(),
            blocks,
            accounts: manifest.allocations.as_ref().map(|allocations| {
                (
                    manifest.clone(),
                    crate::accounts::Accounts::new(allocations),
                )
            }),
        };
        chain.validate_basic()?;
        if let Some((manifest, accounts)) = &mut chain.accounts {
            for block in chain.blocks.iter().skip(1) {
                accounts.apply(manifest, &block.transactions)?;
            }
        }
        Ok(chain)
    }

    pub fn account(&self, address: &str) -> Option<crate::Account> {
        self.accounts
            .as_ref()
            .map(|(_, accounts)| accounts.get(address))
    }

    pub(crate) fn validate_pending(&self, tx: &Transaction) -> Result<(), ChainError> {
        if let Some((manifest, accounts)) = &self.accounts {
            return accounts.validate(manifest, tx);
        }
        tx.verify_signature()
            .map_err(|reason| ChainError::InvalidTransactionSignature {
                id: tx.id.clone(),
                reason,
            })
    }

    pub(crate) fn revalidate_pending(&self, mempool: &mut Vec<Transaction>) {
        if self.accounts.is_some() {
            mempool.retain(|tx| self.validate_pending(tx).is_ok());
        }
    }

    pub fn from_blocks_authorized(
        trusted_ca_id: impl Into<String>,
        trusted_ca_public_key: impl Into<String>,
        network_id: impl Into<String>,
        chain_id: impl Into<String>,
        blocks: Vec<Block>,
        revocations: &RevocationList,
    ) -> Result<Self, ChainError> {
        let chain = Self::from_blocks(
            trusted_ca_id,
            trusted_ca_public_key,
            network_id,
            chain_id,
            blocks,
        )?;
        chain.validate_authorized(revocations)?;
        Ok(chain)
    }

    pub fn into_blocks(self) -> Vec<Block> {
        self.blocks
    }

    pub fn trusted_ca_id(&self) -> &str {
        &self.trusted_ca_id
    }

    pub fn trusted_ca_public_key(&self) -> &str {
        &self.trusted_ca_public_key
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn tip(&self) -> &Block {
        &self.blocks[self.blocks.len() - 1]
    }

    pub fn height(&self) -> u64 {
        self.tip().header.index
    }

    pub fn validate_basic(&self) -> Result<(), ChainError> {
        limits::chain_size(&self.blocks).map_err(ChainError::InvalidManifest)?;
        let Some(genesis) = self.blocks.first() else {
            return Err(ChainError::EmptyChain);
        };
        if genesis.header.index != 0 {
            return Err(ChainError::InvalidGenesisIndex);
        }
        if genesis.header.prev_hash != "GENESIS" {
            return Err(ChainError::InvalidGenesisPrevHash);
        }
        if self.accounts.is_none() && genesis.header.genesis_allocation_hash.is_some() {
            return Err(ChainError::InvalidManifest(
                "account genesis requires its network manifest".into(),
            ));
        }
        self.validate_block_standalone(genesis)?;

        for window in self.blocks.windows(2) {
            let prev = &window[0];
            let current = &window[1];
            self.validate_block_link(prev, current)?;
            self.validate_block_standalone(current)?;
        }
        Ok(())
    }

    fn validate_block_standalone(&self, block: &Block) -> Result<(), ChainError> {
        if block.header.index != 0 && block.header.genesis_allocation_hash.is_some() {
            return Err(ChainError::InvalidManifest(
                "allocation commitment is only valid in genesis".into(),
            ));
        }
        if self.accounts.is_none() {
            for tx in &block.transactions {
                self.validate_pending(tx)?;
            }
        }
        if block.proposer_signature.trim().is_empty() {
            return Err(ChainError::MissingProposerSignature {
                index: block.header.index,
            });
        }

        let expected_hash = Block::calculate_hash(&block.header);
        if block.hash != expected_hash {
            return Err(ChainError::InvalidHash {
                index: block.header.index,
            });
        }

        let expected_tx_root = Block::calculate_tx_root(&block.transactions);
        if block.header.tx_root != expected_tx_root {
            return Err(ChainError::InvalidTxRoot {
                index: block.header.index,
            });
        }

        if block.header.index == 0
            && block.header.proposer_node_id == GENESIS_NODE_ID
            && block.header.proposer_public_key == GENESIS_PUBLIC_KEY
            && block.proposer_signature == GENESIS_SIGNATURE
        {
            return Ok(());
        }
        verify_payload_hex(
            &block.header.proposer_public_key,
            &Block::signing_payload(&block.header),
            &block.proposer_signature,
        )
        .map_err(|e| ChainError::InvalidBlockSignature {
            index: block.header.index,
            reason: e.to_string(),
        })?;

        Ok(())
    }

    pub fn validate_authorized(&self, revocations: &RevocationList) -> Result<(), ChainError> {
        for block in self.blocks.iter().skip(1) {
            let certificate = block.proposer_certificate.clone().ok_or(
                ChainError::MissingProposerCertificate {
                    index: block.header.index,
                },
            )?;
            let proposer = NodeIdentity {
                node_id: block.header.proposer_node_id.clone(),
                role: block.proposer_role,
                public_key: Some(block.header.proposer_public_key.clone()),
                certificate: Some(certificate),
            };
            can_sign_blocks(
                &proposer,
                &self.trusted_ca_id,
                &self.trusted_ca_public_key,
                &self.network_id,
                &self.chain_id,
                revocations,
                BlockAuthorizationContext {
                    now: block.header.timestamp,
                    height: block.header.index,
                },
            )
            .map_err(|e| ChainError::UnauthorizedProposer {
                node_id: proposer.node_id,
                reason: e.to_string(),
            })?;
        }
        Ok(())
    }

    fn validate_block_link(&self, prev: &Block, current: &Block) -> Result<(), ChainError> {
        let expected_index = prev.header.index + 1;
        if current.header.index != expected_index {
            return Err(ChainError::InvalidBlockIndex {
                expected: expected_index,
                actual: current.header.index,
            });
        }
        if current.header.prev_hash != prev.hash {
            return Err(ChainError::InvalidPrevHash {
                index: current.header.index,
            });
        }
        Ok(())
    }

    /// Appends a block after authorization and structural validation.
    pub fn append_block(
        &mut self,
        block: Block,
        proposer: &NodeIdentity,
        revocations: &RevocationList,
        now: u64,
    ) -> Result<(), ChainError> {
        can_sign_blocks(
            proposer,
            &self.trusted_ca_id,
            &self.trusted_ca_public_key,
            &self.network_id,
            &self.chain_id,
            revocations,
            BlockAuthorizationContext {
                now,
                height: block.header.index,
            },
        )
        .map_err(|e| ChainError::UnauthorizedProposer {
            node_id: proposer.node_id.clone(),
            reason: e.to_string(),
        })?;

        if proposer.node_id != block.header.proposer_node_id {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "proposer identity does not match block header".to_string(),
            });
        }
        let Some(cert) = &proposer.certificate else {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "missing certificate".to_string(),
            });
        };
        if block.header.timestamp < cert.not_before || block.header.timestamp > cert.not_after {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "block timestamp is outside proposer certificate validity".to_string(),
            });
        }
        if block.header.timestamp > now.saturating_add(limits::MAX_BLOCK_TIMESTAMP_FUTURE_SKEW) {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "block timestamp is too far in the future".to_string(),
            });
        }
        if cert.node_public_key != block.header.proposer_public_key {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "block proposer public key does not match certificate".to_string(),
            });
        }
        limits::validate_chain_append(&self.blocks, &block).map_err(ChainError::InvalidManifest)?;
        let prev = self.tip();
        self.validate_block_link(prev, &block)?;
        self.validate_block_standalone(&block)?;
        if block.proposer_role != proposer.role || block.proposer_certificate.as_ref() != Some(cert)
        {
            return Err(ChainError::UnauthorizedProposer {
                node_id: proposer.node_id.clone(),
                reason: "block proposer metadata does not match identity".to_string(),
            });
        }
        if let Some((manifest, accounts)) = &mut self.accounts {
            accounts.apply(manifest, &block.transactions)?;
        }
        self.blocks.push(block);
        Ok(())
    }

    pub fn build_next_block_header(
        &self,
        timestamp: u64,
        proposer_node_id: impl Into<String>,
        proposer_public_key: impl Into<String>,
        transactions: &[Transaction],
        nonce: u64,
    ) -> BlockHeader {
        BlockHeader {
            index: self.tip().header.index + 1,
            prev_hash: self.tip().hash.clone(),
            timestamp,
            tx_root: Block::calculate_tx_root(transactions),
            proposer_node_id: proposer_node_id.into(),
            proposer_public_key: proposer_public_key.into(),
            nonce,
            genesis_allocation_hash: None,
        }
    }
}

pub fn make_genesis_block(
    timestamp: u64,
    proposer_node_id: impl Into<String>,
    proposer_public_key: impl Into<String>,
    proposer_signature: impl Into<String>,
) -> Block {
    let transactions: Vec<Transaction> = Vec::new();
    let header = BlockHeader {
        index: 0,
        prev_hash: "GENESIS".to_string(),
        timestamp,
        tx_root: Block::calculate_tx_root(&transactions),
        proposer_node_id: proposer_node_id.into(),
        proposer_public_key: proposer_public_key.into(),
        nonce: 0,
        genesis_allocation_hash: None,
    };
    Block::new_signed(header, transactions, proposer_signature)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{NodeCertificate, NodeIdentity, NodeRole, RevocationList, RevocationRecord};
    use crate::crypto::{generate_signing_key, sign_payload_hex, verifying_key_to_hex};

    fn setup_ca() -> (String, String, ed25519_dalek::SigningKey) {
        let ca = generate_signing_key().unwrap();
        let ca_pub = verifying_key_to_hex(&ca.verifying_key());
        ("local-ca".to_string(), ca_pub, ca)
    }

    fn make_identity(
        ca: &ed25519_dalek::SigningKey,
        ca_id: &str,
        node_id: &str,
        serial: &str,
    ) -> (NodeIdentity, ed25519_dalek::SigningKey) {
        let node_sk = generate_signing_key().unwrap();
        let node_pub = verifying_key_to_hex(&node_sk.verifying_key());
        let mut cert = NodeCertificate {
            version: crate::manifest::MANIFEST_VERSION,
            network_id: crate::manifest::DEFAULT_NETWORK_ID.to_string(),
            chain_id: crate::manifest::DEFAULT_CHAIN_ID.to_string(),
            node_id: node_id.to_string(),
            role: NodeRole::AuthorizedValidator,
            usage: "block-signing".to_string(),
            algorithm: "ed25519".to_string(),
            issuer_ca_id: ca_id.to_string(),
            serial: serial.to_string(),
            not_before: 100,
            not_after: 200,
            node_public_key: node_pub.clone(),
            ca_signature: String::new(),
        };
        cert.ca_signature = sign_payload_hex(ca, &cert.payload_bytes());
        (
            NodeIdentity {
                node_id: node_id.to_string(),
                role: NodeRole::AuthorizedValidator,
                public_key: Some(node_pub),
                certificate: Some(cert),
            },
            node_sk,
        )
    }

    fn sign_header(node_sk: &ed25519_dalek::SigningKey, header: &BlockHeader) -> String {
        sign_payload_hex(node_sk, &Block::signing_payload(header))
    }

    fn make_signed_genesis(
        ca: &ed25519_dalek::SigningKey,
        ca_id: &str,
    ) -> (
        Blockchain,
        NodeIdentity,
        ed25519_dalek::SigningKey,
        String,
        String,
    ) {
        let (identity, node_sk) = make_identity(ca, ca_id, "node-1", "s1");
        let ca_pub = verifying_key_to_hex(&ca.verifying_key());
        let tmp = BlockHeader {
            index: 0,
            prev_hash: "GENESIS".into(),
            timestamp: 100,
            tx_root: Block::calculate_tx_root(&[]),
            proposer_node_id: identity.node_id.clone(),
            proposer_public_key: identity.public_key.clone().unwrap(),
            nonce: 0,
            genesis_allocation_hash: None,
        };
        let sig = sign_header(&node_sk, &tmp);
        let genesis = make_genesis_block(
            100,
            &identity.node_id,
            identity.public_key.clone().unwrap(),
            sig,
        );
        let chain = Blockchain::new(
            ca_id,
            ca_pub.clone(),
            crate::manifest::DEFAULT_NETWORK_ID,
            crate::manifest::DEFAULT_CHAIN_ID,
            genesis,
        )
        .unwrap();
        (chain, identity, node_sk, ca_id.to_string(), ca_pub)
    }

    #[test]
    fn account_block_append_is_atomic_and_matches_replay() {
        let (ca_id, ca_pub, ca) = setup_ca();
        let (node, node_sk) = make_identity(&ca, &ca_id, "node-1", "s1");
        let sender_key = generate_signing_key().unwrap();
        let sender = verifying_key_to_hex(&sender_key.verifying_key());
        let recipient_key = generate_signing_key().unwrap();
        let recipient = verifying_key_to_hex(&recipient_key.verifying_key());
        let mut manifest = crate::NetworkManifest::new(ca_id, ca_pub);
        manifest
            .set_allocations(vec![crate::Allocation {
                account: sender.clone(),
                amount: 100,
            }])
            .unwrap();
        let mut chain =
            Blockchain::from_manifest(&manifest, vec![manifest.expected_genesis()]).unwrap();
        let build = |chain: &Blockchain, transactions: Vec<Transaction>| {
            let header = chain.build_next_block_header(
                150,
                &node.node_id,
                node.public_key.as_ref().unwrap(),
                &transactions,
                0,
            );
            let signature = sign_header(&node_sk, &header);
            Block::new_signed_with_proposer(
                header,
                transactions,
                signature,
                node.role,
                node.certificate.clone(),
            )
        };
        let transfer = |id, amount, nonce| {
            let mut tx = Transaction::new(id, "", &recipient, amount, nonce, "");
            tx.sign_transfer(&manifest, &sender_key);
            tx
        };
        let first = transfer("first", 60, 1);
        let revocations = RevocationList::new();
        let excessive = build(&chain, vec![first.clone(), transfer("second", 50, 2)]);
        assert!(
            chain
                .append_block(excessive, &node, &revocations, 150)
                .unwrap_err()
                .to_string()
                .contains("insufficient funds")
        );
        assert_eq!(chain.height(), 0);
        assert_eq!(chain.account(&sender).unwrap().balance, 100);
        assert_eq!(chain.account(&recipient), Some(crate::Account::default()));
        let valid = build(&chain, vec![first.clone(), transfer("second", 20, 2)]);
        chain.append_block(valid, &node, &revocations, 150).unwrap();
        assert_eq!(
            chain.account(&sender),
            Some(crate::Account {
                balance: 20,
                last_nonce: 2
            })
        );
        assert_eq!(
            chain.account(&recipient),
            Some(crate::Account {
                balance: 80,
                last_nonce: 0
            })
        );
        assert!(
            chain
                .validate_pending(&first)
                .unwrap_err()
                .to_string()
                .contains("already confirmed")
        );
        let replayed = Blockchain::from_manifest(&manifest, chain.blocks().to_vec()).unwrap();
        replayed.validate_authorized(&revocations).unwrap();
        assert_eq!(replayed.account(&sender), chain.account(&sender));
        assert_eq!(replayed.account(&recipient), chain.account(&recipient));
        let mut different = manifest.clone();
        different
            .set_allocations(vec![crate::Allocation {
                account: sender,
                amount: 101,
            }])
            .unwrap();
        assert!(first.verify_transfer_signature(&different).is_err());
        assert!(first.verify_signature().is_err());
    }

    #[test]
    fn block_with_invalid_transaction_signature_is_rejected() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let tx_signer = crate::crypto::generate_signing_key().unwrap();
        let mut tx = Transaction::new("tx-bad", "", "recipient", 10, 1, "");
        tx.sign(&tx_signer);
        tx.amount += 1;
        let header = chain.build_next_block_header(
            110,
            &node.node_id,
            node.public_key.clone().unwrap(),
            std::slice::from_ref(&tx),
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![tx],
            signature,
            node.role,
            node.certificate.clone(),
        );
        let error = Blockchain::from_blocks(
            ca_id,
            "unused-ca-key",
            crate::manifest::DEFAULT_NETWORK_ID,
            crate::manifest::DEFAULT_CHAIN_ID,
            vec![chain.blocks()[0].clone(), block],
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ChainError::InvalidTransactionSignature { .. }
        ));
    }

    #[test]
    fn genesis_chain_is_valid() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (chain, _, _, _, _) = make_signed_genesis(&ca, &ca_id);
        assert_eq!(chain.height(), 0);
        assert_eq!(chain.blocks().len(), 1);
    }

    #[test]
    fn authorized_node_can_append_block() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let revocations = RevocationList::new();
        let mut tx = Transaction::new("tx-1", "", "bob", 10, 1, "");
        let tx_signer = crate::crypto::generate_signing_key().unwrap();
        tx.sign(&tx_signer);
        let header = chain.build_next_block_header(
            110,
            &node.node_id,
            node.public_key.clone().unwrap(),
            std::slice::from_ref(&tx),
            0,
        );
        let sig = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![tx],
            sig,
            node.role,
            node.certificate.clone(),
        );
        chain.append_block(block, &node, &revocations, 150).unwrap();
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn future_block_timestamp_beyond_skew_is_rejected_on_admission() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let header = chain.build_next_block_header(
            181,
            node.node_id.clone(),
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        let error = chain
            .append_block(block, &node, &RevocationList::new(), 150)
            .unwrap_err();
        assert!(error.to_string().contains("too far in the future"));
    }

    #[test]
    fn block_timestamp_outside_certificate_validity_is_rejected_on_admission() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let header = chain.build_next_block_header(
            99,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        let error = chain
            .append_block(block, &node, &RevocationList::new(), 150)
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("block timestamp is outside proposer certificate validity")
        );
    }

    #[test]
    fn historical_validation_uses_signed_block_time_after_certificate_expiry() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let revocations = RevocationList::new();
        let header = chain.build_next_block_header(
            150,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        chain.append_block(block, &node, &revocations, 180).unwrap();
        let header = chain.build_next_block_header(
            190,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        let error = chain
            .append_block(block, &node, &revocations, 201)
            .unwrap_err();
        assert!(error.to_string().contains("certificate is expired"));
        chain.validate_authorized(&revocations).unwrap();
    }

    #[test]
    fn effective_revocation_height_preserves_prior_blocks() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let mut revocations = RevocationList::new();
        revocations
            .revoke(RevocationRecord {
                serial: "s1".into(),
                revoked_at: 120,
                effective_at_height: 2,
                reason: "key compromise".into(),
            })
            .unwrap();

        let header = chain.build_next_block_header(
            110,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        chain.append_block(block, &node, &revocations, 150).unwrap();
        chain.validate_authorized(&revocations).unwrap();

        let header = chain.build_next_block_header(
            120,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let signature = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            signature,
            node.role,
            node.certificate.clone(),
        );
        let error = chain
            .append_block(block, &node, &revocations, 150)
            .unwrap_err();
        assert!(matches!(error, ChainError::UnauthorizedProposer { .. }));
        assert_eq!(chain.height(), 1);
    }

    #[test]
    fn revoked_node_cannot_append_block() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let mut revocations = RevocationList::new();
        revocations
            .revoke(RevocationRecord {
                serial: "s1".into(),
                revoked_at: 120,
                effective_at_height: 1,
                reason: "key compromise".into(),
            })
            .unwrap();
        let header = chain.build_next_block_header(
            130,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let sig = sign_header(&node_sk, &header);
        let block = Block::new_signed_with_proposer(
            header,
            vec![],
            sig,
            node.role,
            node.certificate.clone(),
        );
        let err = chain
            .append_block(block, &node, &revocations, 150)
            .unwrap_err();
        assert!(matches!(err, ChainError::UnauthorizedProposer { .. }));
    }

    #[test]
    fn tampered_block_hash_is_rejected() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let revocations = RevocationList::new();
        let header = chain.build_next_block_header(
            110,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let sig = sign_header(&node_sk, &header);
        let mut block = Block::new_signed(header, vec![], sig);
        block.hash = "deadbeef".to_string();
        let err = chain
            .append_block(block, &node, &revocations, 150)
            .unwrap_err();
        assert!(matches!(err, ChainError::InvalidHash { index: 1 }));
    }

    #[test]
    fn invalid_block_signature_is_rejected() {
        let (ca_id, _ca_pub, ca) = setup_ca();
        let (mut chain, node, _node_sk, _, _) = make_signed_genesis(&ca, &ca_id);
        let revocations = RevocationList::new();
        let header = chain.build_next_block_header(
            110,
            &node.node_id,
            node.public_key.clone().unwrap(),
            &[],
            0,
        );
        let bad_sig = "00".repeat(64);
        let block = Block::new_signed(header, vec![], bad_sig);
        let err = chain
            .append_block(block, &node, &revocations, 150)
            .unwrap_err();
        assert!(matches!(
            err,
            ChainError::InvalidBlockSignature { index: 1, .. }
        ));
    }
}
