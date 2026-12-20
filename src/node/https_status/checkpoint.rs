use super::VerifiedChain;
use crate::{NetworkManifest, RevocationList, network::MAX_JSON_LINE_BYTES, storage};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

const FILE_NAME: &str = "devnet-checkpoint.json";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Checkpoint {
    version: u32,
    manifest: NetworkManifest,
    height: u64,
    tip_hash: String,
    revocations: RevocationList,
}

impl VerifiedChain {
    /// Compare with the last accepted snapshot and advance the local checkpoint atomically.
    pub fn save_checkpoint(&self, profile: &Path) -> Result<(), String> {
        let path = profile.join(FILE_NAME);
        self.advance_checkpoint(profile, &path)
            .map_err(|error| format!("Wallet checkpoint ({}): {error}", path.display()))
    }

    fn advance_checkpoint(&self, profile: &Path, path: &Path) -> Result<(), String> {
        let _lock = storage::StateLock::acquire(profile).map_err(|error| error.to_string())?;
        let candidate = Checkpoint {
            version: 1,
            manifest: self.manifest.clone(),
            height: self.chain.height(),
            tip_hash: self.chain.tip().hash.clone(),
            revocations: self.revocations.clone(),
        };
        if let Some(previous) = load(path)? {
            if previous.version != candidate.version {
                return Err("Unsupported checkpoint version.".into());
            }
            if previous.manifest != candidate.manifest {
                return Err("The checkpoint belongs to a different devnet manifest.".into());
            }
            previous.revocations.verify(
                &self.manifest.trusted_ca_id,
                &self.manifest.trusted_ca_public_key,
                &self.manifest.network_id,
                &self.manifest.chain_id,
            )?;
            let block = usize::try_from(previous.height)
                .ok()
                .and_then(|height| self.chain.blocks().get(height));
            if block.is_none_or(|block| block.hash != previous.tip_hash) {
                return Err("The observer returned a shorter or divergent chain.".into());
            }
            if !candidate.revocations.is_successor_of(&previous.revocations) {
                return Err("The observer's revocation list conflicts with the saved list.".into());
            }
            if previous == candidate {
                return Ok(());
            }
        }
        let raw = serde_json::to_vec(&candidate).map_err(|error| error.to_string())?;
        if raw.len() > MAX_JSON_LINE_BYTES {
            return Err("Checkpoint exceeds the size limit.".into());
        }
        storage::write_atomically(path, &raw).map_err(|error| error.to_string())
    }
}

fn load(path: &Path) -> Result<Option<Checkpoint>, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let mut raw = Vec::new();
    file.take(MAX_JSON_LINE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|error| error.to_string())?;
    if raw.len() > MAX_JSON_LINE_BYTES {
        return Err("Checkpoint exceeds the size limit.".into());
    }
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|error| format!("Invalid checkpoint: {error}"))
}
