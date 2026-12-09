//! CReamChainCLI core library.
//!
//! Early scaffold for the CryptoRust node/CLI core.
//! Architecture and protocol details should be documented in `CryptoBrief/`.

/// Returns the node product name used by the CLI.
pub fn product_name() -> &'static str {
    "CReamChainCLI"
}

/// Returns a human-readable startup banner.
pub fn startup_banner() -> String {
    format!("{} v{}", product_name(), env!("CARGO_PKG_VERSION"))
}

/// Minimal node role model (placeholder, to be expanded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    /// Validator/miner node authorized by an internal CA certificate.
    AuthorizedValidator,
    /// Read-only/relay node without block-signing authority.
    Observer,
}

/// Returns whether a role is allowed to propose/sign blocks.
///
/// NOTE: Real authorization will be based on CA-issued certificates with revocation checks.
pub fn can_sign_blocks(role: NodeRole) -> bool {
    matches!(role, NodeRole::AuthorizedValidator)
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

    #[test]
    fn only_authorized_validator_can_sign_blocks() {
        assert!(can_sign_blocks(NodeRole::AuthorizedValidator));
        assert!(!can_sign_blocks(NodeRole::Observer));
    }
}
