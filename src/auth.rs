use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    /// Validator/miner node authorized by an internal CA certificate.
    AuthorizedValidator,
    /// Read-only/relay node without block-signing authority.
    Observer,
}

/// Certificate issued by an internal CA for a node identity.
///
/// NOTE: Cryptographic signature verification is not implemented yet.
/// This is a domain-model placeholder for policy checks and tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertificate {
    pub node_id: String,
    pub issuer_ca_id: String,
    pub serial: String,
    pub not_before: u64,
    pub not_after: u64,
    /// Placeholder for CA signature material.
    pub ca_signature: String,
}

impl NodeCertificate {
    pub fn is_time_valid(&self, now: u64) -> bool {
        now >= self.not_before && now <= self.not_after
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub serial: String,
    pub revoked_at: u64,
    pub reason: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    revoked_serials: BTreeSet<String>,
}

impl RevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, record: RevocationRecord) {
        self.revoked_serials.insert(record.serial);
    }

    pub fn is_revoked(&self, serial: &str) -> bool {
        self.revoked_serials.contains(serial)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub node_id: String,
    pub role: NodeRole,
    pub certificate: Option<NodeCertificate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    RoleNotAllowed,
    MissingCertificate,
    UntrustedIssuer { issuer_ca_id: String },
    CertificateNotYetValid,
    CertificateExpired,
    CertificateRevoked { serial: String },
    InvalidCertificateSignature,
}

impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RoleNotAllowed => write!(f, "node role is not allowed to sign blocks"),
            Self::MissingCertificate => write!(f, "missing node certificate"),
            Self::UntrustedIssuer { issuer_ca_id } => {
                write!(f, "untrusted certificate issuer: {issuer_ca_id}")
            }
            Self::CertificateNotYetValid => write!(f, "certificate is not valid yet"),
            Self::CertificateExpired => write!(f, "certificate is expired"),
            Self::CertificateRevoked { serial } => {
                write!(f, "certificate is revoked (serial: {serial})")
            }
            Self::InvalidCertificateSignature => write!(f, "invalid CA signature"),
        }
    }
}

impl std::error::Error for AuthorizationError {}

/// Checks whether a node may propose/sign blocks.
///
/// MVP policy:
/// - role must be `AuthorizedValidator`
/// - certificate must exist
/// - certificate issuer must match trusted internal CA
/// - certificate must be time-valid
/// - certificate must not be revoked
/// - CA signature placeholder must be non-empty and match expected format
pub fn can_sign_blocks(
    identity: &NodeIdentity,
    trusted_ca_id: &str,
    revocations: &RevocationList,
    now: u64,
) -> Result<(), AuthorizationError> {
    if identity.role != NodeRole::AuthorizedValidator {
        return Err(AuthorizationError::RoleNotAllowed);
    }

    let cert = identity
        .certificate
        .as_ref()
        .ok_or(AuthorizationError::MissingCertificate)?;

    if cert.issuer_ca_id != trusted_ca_id {
        return Err(AuthorizationError::UntrustedIssuer {
            issuer_ca_id: cert.issuer_ca_id.clone(),
        });
    }

    // Placeholder "signature verification": real PKI verification will replace this.
    let expected_prefix = format!("CA-SIG:{trusted_ca_id}:{}:", cert.node_id);
    if cert.ca_signature.is_empty() || !cert.ca_signature.starts_with(&expected_prefix) {
        return Err(AuthorizationError::InvalidCertificateSignature);
    }

    if now < cert.not_before {
        return Err(AuthorizationError::CertificateNotYetValid);
    }
    if now > cert.not_after {
        return Err(AuthorizationError::CertificateExpired);
    }
    if revocations.is_revoked(&cert.serial) {
        return Err(AuthorizationError::CertificateRevoked {
            serial: cert.serial.clone(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_ca() -> &'static str {
        "local-ca"
    }

    fn valid_cert(node_id: &str, serial: &str) -> NodeCertificate {
        NodeCertificate {
            node_id: node_id.to_string(),
            issuer_ca_id: trusted_ca().to_string(),
            serial: serial.to_string(),
            not_before: 100,
            not_after: 200,
            ca_signature: format!("CA-SIG:{}:{}:test", trusted_ca(), node_id),
        }
    }

    fn validator_identity() -> NodeIdentity {
        NodeIdentity {
            node_id: "node-1".to_string(),
            role: NodeRole::AuthorizedValidator,
            certificate: Some(valid_cert("node-1", "serial-1")),
        }
    }

    #[test]
    fn authorized_validator_with_valid_cert_can_sign() {
        let identity = validator_identity();
        let revocations = RevocationList::new();
        assert!(can_sign_blocks(&identity, trusted_ca(), &revocations, 150).is_ok());
    }

    #[test]
    fn observer_cannot_sign() {
        let mut identity = validator_identity();
        identity.role = NodeRole::Observer;
        let revocations = RevocationList::new();
        let err = can_sign_blocks(&identity, trusted_ca(), &revocations, 150).unwrap_err();
        assert!(matches!(err, AuthorizationError::RoleNotAllowed));
    }

    #[test]
    fn revoked_certificate_is_rejected() {
        let identity = validator_identity();
        let mut revocations = RevocationList::new();
        revocations.revoke(RevocationRecord {
            serial: "serial-1".to_string(),
            revoked_at: 120,
            reason: "compromised".to_string(),
        });
        let err = can_sign_blocks(&identity, trusted_ca(), &revocations, 150).unwrap_err();
        assert!(matches!(err, AuthorizationError::CertificateRevoked { .. }));
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let identity = validator_identity();
        let revocations = RevocationList::new();
        let err = can_sign_blocks(&identity, trusted_ca(), &revocations, 201).unwrap_err();
        assert!(matches!(err, AuthorizationError::CertificateExpired));
    }

    #[test]
    fn untrusted_issuer_is_rejected() {
        let mut identity = validator_identity();
        if let Some(cert) = identity.certificate.as_mut() {
            cert.issuer_ca_id = "other-ca".to_string();
            cert.ca_signature = "CA-SIG:other-ca:node-1:test".to_string();
        }
        let revocations = RevocationList::new();
        let err = can_sign_blocks(&identity, trusted_ca(), &revocations, 150).unwrap_err();
        assert!(matches!(err, AuthorizationError::UntrustedIssuer { .. }));
    }
}
