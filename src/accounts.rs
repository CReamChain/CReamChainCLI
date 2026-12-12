use crate::{ChainError, NetworkManifest, Transaction, crypto};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub(crate) const MAX_ALLOCATIONS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub account: String,
    pub amount: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u64,
    pub last_nonce: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Accounts {
    entries: BTreeMap<String, Account>,
    confirmed: HashSet<String>,
}

pub(crate) fn account_key(address: &str) -> Result<ed25519_dalek::VerifyingKey, String> {
    let key = crypto::verifying_key_from_hex(address).map_err(|error| error.to_string())?;
    let point = key.to_edwards();
    if hex::encode(point.compress().to_bytes()) != address
        || key.is_weak()
        || !point.is_torsion_free()
    {
        return Err(
            "account address must be a canonical Ed25519 public key in lowercase hex".into(),
        );
    }
    Ok(key)
}

pub fn validate_account_address(address: &str) -> Result<(), String> {
    account_key(address).map(|_| ())
}

impl Accounts {
    pub(crate) fn new(allocations: &[Allocation]) -> Self {
        Self {
            entries: allocations
                .iter()
                .map(|entry| {
                    (
                        entry.account.clone(),
                        Account {
                            balance: entry.amount,
                            last_nonce: 0,
                        },
                    )
                })
                .collect(),
            confirmed: HashSet::new(),
        }
    }

    pub(crate) fn get(&self, address: &str) -> Account {
        self.entries.get(address).copied().unwrap_or_default()
    }

    pub(crate) fn validate(
        &self,
        manifest: &NetworkManifest,
        transaction: &Transaction,
    ) -> Result<(), ChainError> {
        self.transition(
            manifest,
            transaction,
            self.get(&transaction.from),
            self.get(&transaction.to),
        )
        .map(|_| ())
    }

    fn transition(
        &self,
        manifest: &NetworkManifest,
        tx: &Transaction,
        sender: Account,
        recipient: Account,
    ) -> Result<(Account, Account), ChainError> {
        let invalid = |reason| ChainError::InvalidTransfer {
            id: tx.id.clone(),
            reason,
        };
        tx.verify_transfer_signature(manifest).map_err(invalid)?;
        if tx.id.trim().is_empty() || tx.amount == 0 || tx.from == tx.to {
            return Err(invalid(
                "transfer needs an ID, a positive amount and a distinct recipient".into(),
            ));
        }
        if self.confirmed.contains(&tx.id) {
            return Err(invalid("transaction ID is already confirmed".into()));
        }
        let next = sender
            .last_nonce
            .checked_add(1)
            .ok_or_else(|| invalid("sender nonce exhausted".into()))?;
        if tx.nonce != next {
            return Err(invalid(format!("expected sender nonce {next}")));
        }
        let balance = sender
            .balance
            .checked_sub(tx.amount)
            .ok_or_else(|| invalid("insufficient funds".into()))?;
        let credited = recipient
            .balance
            .checked_add(tx.amount)
            .ok_or_else(|| invalid("recipient balance overflow".into()))?;
        Ok((
            Account {
                balance,
                last_nonce: next,
            },
            Account {
                balance: credited,
                ..recipient
            },
        ))
    }

    pub(crate) fn apply(
        &mut self,
        manifest: &NetworkManifest,
        transactions: &[Transaction],
    ) -> Result<(), ChainError> {
        let mut changes = BTreeMap::new();
        let mut ids = HashSet::new();
        for tx in transactions {
            let (sender, recipient) = self.transition(
                manifest,
                tx,
                changes
                    .get(&tx.from)
                    .copied()
                    .unwrap_or_else(|| self.get(&tx.from)),
                changes
                    .get(&tx.to)
                    .copied()
                    .unwrap_or_else(|| self.get(&tx.to)),
            )?;
            if !ids.insert(&tx.id) {
                return Err(ChainError::InvalidTransfer {
                    id: tx.id.clone(),
                    reason: "duplicate transaction ID in block".into(),
                });
            }
            changes.insert(tx.from.clone(), sender);
            changes.insert(tx.to.clone(), recipient);
        }
        self.entries.extend(changes);
        self.confirmed.extend(ids.into_iter().cloned());
        Ok(())
    }
}
