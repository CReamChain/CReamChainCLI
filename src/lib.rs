//! CReamChainCLI core library.
//!
//! Early scaffold for the CryptoRust node/CLI core.
//! Architecture and protocol details should be documented in `CryptoBrief/`.

pub mod auth;
pub mod chain;
pub mod commands;
pub mod model;
pub mod storage;

pub use auth::{
    AuthorizationError, NodeCertificate, NodeIdentity, NodeRole, RevocationList, RevocationRecord,
    can_sign_blocks,
};
pub use chain::{Blockchain, make_genesis_block};
pub use model::{Block, BlockHeader, ChainError, Transaction};
pub use storage::{
    InitConfig, NodeState, StorageError, init_state, load_state, save_state, state_path,
};

/// Returns the node product name used by the CLI.
pub fn product_name() -> &'static str {
    "CReamChainCLI"
}

/// Returns a human-readable startup banner.
pub fn startup_banner() -> String {
    format!("{} v{}", product_name(), env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_banner_contains_name_and_version() {
        let banner = startup_banner();
        assert!(banner.contains("CReamChainCLI"));
        assert!(banner.contains(env!("CARGO_PKG_VERSION")));
    }
}
