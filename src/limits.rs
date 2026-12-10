use crate::model::{Block, Transaction};

pub const MAX_MEMPOOL_TRANSACTIONS: usize = 10_000;
pub const MAX_TRANSACTION_BYTES: usize = 64 * 1024;
pub const MAX_MEMPOOL_BYTES: usize = 1024 * 1024;
pub const MAX_BLOCK_TRANSACTIONS: usize = 10_000;
pub const MAX_BLOCK_BYTES: usize = 512 * 1024;
pub const MAX_CHAIN_BLOCKS: usize = 100_000;
pub const MAX_CHAIN_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_STATE_FILE_BYTES: usize = 80 * 1024 * 1024;
pub const MAX_BLOCKS_PER_CHAIN_PAGE: usize = 64;
/// Maximum tolerated future skew for a newly admitted block timestamp.
pub const MAX_BLOCK_TIMESTAMP_FUTURE_SKEW: u64 = 30;

pub fn transaction_size(transaction: &Transaction) -> Result<usize, String> {
    let size = transaction
        .serialized_size()
        .map_err(|error| format!("failed to serialize transaction size: {error}"))?;
    if size > MAX_TRANSACTION_BYTES {
        return Err(format!(
            "transaction '{}' exceeds configured size limit",
            transaction.id
        ));
    }
    Ok(size)
}

pub fn block_size(block: &Block) -> Result<usize, String> {
    if block.transactions.len() > MAX_BLOCK_TRANSACTIONS {
        return Err("block exceeds configured transaction limit".into());
    }
    for transaction in &block.transactions {
        transaction_size(transaction)?;
    }
    let size = serde_json::to_vec(block)
        .map_err(|error| format!("failed to serialize block size: {error}"))?
        .len();
    if size > MAX_BLOCK_BYTES {
        return Err("block exceeds configured byte limit".into());
    }
    Ok(size)
}

pub fn validate_chain_append(blocks: &[Block], block: &Block) -> Result<(), String> {
    let current_size = chain_size(blocks)?;
    let block_size = block_size(block)?;
    let new_count = blocks
        .len()
        .checked_add(1)
        .ok_or_else(|| "chain block count overflow".to_string())?;
    if new_count > MAX_CHAIN_BLOCKS {
        return Err("chain exceeds configured block limit".into());
    }
    let total = current_size
        .checked_add(block_size)
        .and_then(|size| size.checked_add(1))
        .ok_or_else(|| "chain serialized size overflow".to_string())?;
    if total > MAX_CHAIN_BYTES {
        return Err("chain exceeds configured byte limit".into());
    }
    Ok(())
}

pub fn chain_size(blocks: &[Block]) -> Result<usize, String> {
    if blocks.len() > MAX_CHAIN_BLOCKS {
        return Err("chain exceeds configured block limit".into());
    }
    let mut total = 2usize;
    for (index, block) in blocks.iter().enumerate() {
        total = total
            .checked_add(block_size(block)?)
            .and_then(|size| size.checked_add(usize::from(index > 0)))
            .ok_or_else(|| "chain serialized size overflow".to_string())?;
        if total > MAX_CHAIN_BYTES {
            return Err("chain exceeds configured byte limit".into());
        }
    }
    Ok(total)
}
