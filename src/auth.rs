use crate::crypto::{canonical_payload, sign_payload_hex, verify_payload_hex};
use crate::manifest::MANIFEST_VERSION;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    /// Validator/miner node authorized by an internal CA certificate.
    AuthorizedValidator,
    /// Read-only/relay node without block-signing authority.
    Observer,
}

/// Certificate issued by an internal CA for a node identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCertificate {
    pub version: u32,
    pub network_id: String,
    pub chain_id: String,
    pub node_id: String,
    pub role: NodeRole,
    pub usage: String,
    pub algorithm: String,
    pub issuer_ca_id: String,
    pub serial: String,
    pub not_before: u64,
    pub not_after: u64,
    pub node_public_key: String,
    /// Ed25519 signature (hex) by CA over certificate payload.
    pub ca_signature: String,
}

impl NodeCertificate {
    pub fn payload_bytes(&self) -> Vec<u8> {
        canonical_payload(
            b"creamchain/certificate/v1",
            &[
                self.version.to_be_bytes().to_vec(),
                self.network_id.as_bytes().to_vec(),
                self.chain_id.as_bytes().to_vec(),
                self.node_id.as_bytes().to_vec(),
                vec![match self.role {
                    NodeRole::AuthorizedValidator => 1,
                    NodeRole::Observer => 2,
                }],
                self.usage.as_bytes().to_vec(),
                self.algorithm.as_bytes().to_vec(),
                self.issuer_ca_id.as_bytes().to_vec(),
                self.serial.as_bytes().to_vec(),
                self.not_before.to_be_bytes().to_vec(),
                self.not_after.to_be_bytes().to_vec(),
                self.node_public_key.as_bytes().to_vec(),
            ],
        )
    }

    pub fn is_time_valid(&self, now: u64) -> bool {
        now >= self.not_before && now <= self.not_after
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub serial: String,
    pub revoked_at: u64,
    pub effective_at_height: u64,
    pub reason: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    #[serde(default)]
    pub sequence: u64,
    records: BTreeMap<String, RevocationRecord>,
    pub issuer_ca_id: String,
    pub signature: String,
}

impl RevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, record: RevocationRecord) -> Result<(), &'static str> {
        if let Some(existing) = self.records.get(&record.serial) {
            return if existing == &record {
                Ok(())
            } else {
                Err("revocation records are immutable")
            };
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("revocation sequence exhausted")?;
        self.records.insert(record.serial.clone(), record);
        Ok(())
    }

    pub fn is_revoked_at_height(&self, serial: &str, height: u64) -> bool {
        self.records
            .get(serial)
            .is_some_and(|record| height >= record.effective_at_height)
    }

    pub fn records(&self) -> impl Iterator<Item = &RevocationRecord> {
        self.records.values()
    }

    pub fn is_successor_of(&self, previous: &Self) -> bool {
        if self.sequence == previous.sequence {
            return self == previous;
        }
        self.sequence > previous.sequence
            && previous
                .records
                .iter()
                .all(|(serial, record)| self.records.get(serial) == Some(record))
    }

    pub fn payload_bytes(&self, network_id: &str, chain_id: &str) -> Vec<u8> {
        let mut fields = vec![
            network_id.as_bytes().to_vec(),
            chain_id.as_bytes().to_vec(),
            self.issuer_ca_id.as_bytes().to_vec(),
            self.sequence.to_be_bytes().to_vec(),
        ];
        for record in self.records.values() {
            fields.extend([
                record.serial.as_bytes().to_vec(),
                record.revoked_at.to_be_bytes().to_vec(),
                record.effective_at_height.to_be_bytes().to_vec(),
                record.reason.as_bytes().to_vec(),
            ]);
        }
        canonical_payload(b"creamchain/revocation-list/v1", &fields)
    }

    pub fn sign(&mut self, ca_id: &str, network_id: &str, chain_id: &str, key: &SigningKey) {
        self.issuer_ca_id = ca_id.to_string();
        self.signature = sign_payload_hex(key, &self.payload_bytes(network_id, chain_id));
    }

    pub fn verify(
        &self,
        trusted_ca_id: &str,
        trusted_ca_public_key: &str,
        network_id: &str,
        chain_id: &str,
    ) -> Result<(), String> {
        if self.issuer_ca_id != trusted_ca_id {
            return Err("revocation list issuer mismatch".into());
        }
        if self
            .records
            .iter()
            .any(|(key, record)| key != &record.serial)
        {
            return Err("revocation list record key does not match signed serial".into());
        }
        verify_payload_hex(
            trusted_ca_public_key,
            &self.payload_bytes(network_id, chain_id),
            &self.signature,
        )
        .map_err(|e| format!("invalid revocation list signature: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub node_id: String,
    pub role: NodeRole,
    pub public_key: Option<String>,
    pub certificate: Option<NodeCertificate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    RoleNotAllowed,
    MissingCertificate,
    MissingPublicKey,
    PublicKeyMismatch,
    UntrustedIssuer { issuer_ca_id: String },
    CertificateNotYetValid,
    CertificateExpired,
    CertificateRevoked { serial: String },
    InvalidCertificateSignature(String),
    CertificateVersionMismatch { expected: u32, actual: u32 },
    CertificateNetworkMismatch,
    CertificateRoleMismatch,
    InvalidCertificateUsage,
    UnsupportedCertificateAlgorithm(String),
}

impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RoleNotAllowed => write!(f, "node role is not allowed to sign blocks"),
            Self::MissingCertificate => write!(f, "missing node certificate"),
            Self::MissingPublicKey => write!(f, "missing node public key"),
            Self::PublicKeyMismatch => write!(f, "node public key does not match certificate"),
            Self::UntrustedIssuer { issuer_ca_id } => {
                write!(f, "untrusted certificate issuer: {issuer_ca_id}")
            }
            Self::CertificateNotYetValid => write!(f, "certificate is not valid yet"),
            Self::CertificateExpired => write!(f, "certificate is expired"),
            Self::CertificateRevoked { serial } => {
                write!(f, "certificate is revoked (serial: {serial})")
            }
            Self::InvalidCertificateSignature(e) => write!(f, "invalid CA signature: {e}"),
            Self::CertificateVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "certificate version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::CertificateNetworkMismatch => write!(f, "certificate network identity mismatch"),
            Self::CertificateRoleMismatch => write!(f, "certificate role does not match node role"),
            Self::InvalidCertificateUsage => {
                write!(f, "certificate usage does not authorize block signing")
            }
            Self::UnsupportedCertificateAlgorithm(algorithm) => {
                write!(f, "unsupported certificate algorithm: {algorithm}")
            }
        }
    }
}

impl std::error::Error for AuthorizationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAuthorizationContext {
    pub now: u64,
    pub height: u64,
}

/// Checks whether a node may propose/sign blocks.
pub fn can_sign_blocks(
    identity: &NodeIdentity,
    trusted_ca_id: &str,
    trusted_ca_public_key: &str,
    network_id: &str,
    chain_id: &str,
    revocations: &RevocationList,
    context: BlockAuthorizationContext,
) -> Result<(), AuthorizationError> {
    if identity.role != NodeRole::AuthorizedValidator {
        return Err(AuthorizationError::RoleNotAllowed);
    }

    let cert = identity
        .certificate
        .as_ref()
        .ok_or(AuthorizationError::MissingCertificate)?;
    if cert.version != MANIFEST_VERSION {
        return Err(AuthorizationError::CertificateVersionMismatch {
            expected: MANIFEST_VERSION,
            actual: cert.version,
        });
    }
    if cert.network_id != network_id || cert.chain_id != chain_id {
        return Err(AuthorizationError::CertificateNetworkMismatch);
    }
    if cert.role != identity.role {
        return Err(AuthorizationError::CertificateRoleMismatch);
    }
    if cert.usage != "block-signing" {
        return Err(AuthorizationError::InvalidCertificateUsage);
    }
    if cert.algorithm != "ed25519" {
        return Err(AuthorizationError::UnsupportedCertificateAlgorithm(
            cert.algorithm.clone(),
        ));
    }
    let node_pub = identity
        .public_key
        .as_ref()
        .ok_or(AuthorizationError::MissingPublicKey)?;

    if cert.issuer_ca_id != trusted_ca_id {
        return Err(AuthorizationError::UntrustedIssuer {
            issuer_ca_id: cert.issuer_ca_id.clone(),
        });
    }
    if &cert.node_public_key != node_pub || cert.node_id != identity.node_id {
        return Err(AuthorizationError::PublicKeyMismatch);
    }

    verify_payload_hex(
        trusted_ca_public_key,
        &cert.payload_bytes(),
        &cert.ca_signature,
    )
    .map_err(|e| AuthorizationError::InvalidCertificateSignature(e.to_string()))?;

    if context.now < cert.not_before {
        return Err(AuthorizationError::CertificateNotYetValid);
    }
    if context.now > cert.not_after {
        return Err(AuthorizationError::CertificateExpired);
    }
    if revocations.is_revoked_at_height(&cert.serial, context.height) {
        return Err(AuthorizationError::CertificateRevoked {
            serial: cert.serial.clone(),
        });
    }

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_signing_key, sign_payload_hex, verifying_key_to_hex};

    fn setup() -> (String, String, ed25519_dalek::SigningKey) {
        let ca = generate_signing_key().unwrap();
        let ca_pub = verifying_key_to_hex(&ca.verifying_key());
        ("local-ca".to_string(), ca_pub, ca)
    }

    fn make_cert(
        ca: &ed25519_dalek::SigningKey,
        ca_id: &str,
        node_id: &str,
        serial: &str,
        node_pub: &str,
        nbf: u64,
        exp: u64,
    ) -> NodeCertificate {
        let mut cert = NodeCertificate {
            version: MANIFEST_VERSION,
            network_id: crate::manifest::DEFAULT_NETWORK_ID.to_string(),
            chain_id: crate::manifest::DEFAULT_CHAIN_ID.to_string(),
            node_id: node_id.to_string(),
            role: NodeRole::AuthorizedValidator,
            usage: "block-signing".to_string(),
            algorithm: "ed25519".to_string(),
            issuer_ca_id: ca_id.to_string(),
            serial: serial.to_string(),
            not_before: nbf,
            not_after: exp,
            node_public_key: node_pub.to_string(),
            ca_signature: String::new(),
        };
        cert.ca_signature = sign_payload_hex(ca, &cert.payload_bytes());
        cert
    }

    fn validator_identity(ca: &ed25519_dalek::SigningKey, ca_id: &str) -> NodeIdentity {
        let node = generate_signing_key().unwrap();
        let node_pub = verifying_key_to_hex(&node.verifying_key());
        let cert = make_cert(ca, ca_id, "node-1", "serial-1", &node_pub, 100, 200);
        NodeIdentity {
            node_id: "node-1".into(),
            role: NodeRole::AuthorizedValidator,
            public_key: Some(node_pub),
            certificate: Some(cert),
        }
    }

    #[test]
    fn signed_revocation_list_is_verified() {
        let (ca_id, ca_pub, ca) = setup();
        let mut list = RevocationList::new();
        list.revoke(RevocationRecord {
            serial: "serial-1".into(),
            revoked_at: 120,
            effective_at_height: 5,
            reason: "compromised".into(),
        })
        .unwrap();
        list.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        assert!(
            list.verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .is_ok()
        );
        list.revoke(RevocationRecord {
            serial: "serial-2".into(),
            revoked_at: 121,
            effective_at_height: 6,
            reason: "tampered".into(),
        })
        .unwrap();
        assert!(
            list.verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .is_err()
        );
        list.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        list.records
            .get_mut("serial-1")
            .unwrap()
            .effective_at_height += 1;
        assert!(
            list.verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .is_err()
        );
    }

    #[test]
    fn revocation_list_requires_keys_to_match_signed_serials() {
        let (ca_id, ca_pub, ca) = setup();
        let mut list = RevocationList::new();
        list.revoke(RevocationRecord {
            serial: "serial-1".into(),
            revoked_at: 120,
            effective_at_height: 5,
            reason: "test".into(),
        })
        .unwrap();
        list.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        list.verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
            .unwrap();
        assert!(!list.is_revoked_at_height("serial-1", 4));
        assert!(list.is_revoked_at_height("serial-1", 5));

        let mut malformed = RevocationList::new();
        malformed.records.insert(
            "incorrect-index".into(),
            list.records().next().unwrap().clone(),
        );
        malformed.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        assert_eq!(
            malformed
                .verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .unwrap_err(),
            "revocation list record key does not match signed serial"
        );
    }

    #[test]
    fn revocation_sequence_is_signed_and_requires_exact_successor() {
        let mut immutable = RevocationList::new();
        let original = RevocationRecord {
            serial: "immutable".into(),
            revoked_at: 120,
            effective_at_height: 5,
            reason: "first".into(),
        };
        immutable.revoke(original.clone()).unwrap();
        let sequence = immutable.sequence;
        immutable.revoke(original).unwrap();
        assert_eq!(immutable.sequence, sequence);
        assert!(
            immutable
                .revoke(RevocationRecord {
                    serial: "immutable".into(),
                    revoked_at: 121,
                    effective_at_height: 6,
                    reason: "changed".into(),
                })
                .is_err()
        );
        immutable.sequence = u64::MAX;
        assert!(
            immutable
                .revoke(RevocationRecord {
                    serial: "overflow".into(),
                    revoked_at: 122,
                    effective_at_height: 7,
                    reason: "test".into(),
                })
                .is_err()
        );

        let (ca_id, ca_pub, ca) = setup();
        let mut first = RevocationList::new();
        first
            .revoke(RevocationRecord {
                serial: "serial-1".into(),
                revoked_at: 120,
                effective_at_height: 5,
                reason: "compromised".into(),
            })
            .unwrap();
        first.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        assert!(
            first
                .verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .is_ok()
        );

        let mut successor = first.clone();
        successor
            .revoke(RevocationRecord {
                serial: "serial-2".into(),
                revoked_at: 121,
                effective_at_height: 8,
                reason: "compromised".into(),
            })
            .unwrap();
        successor.sign(&ca_id, "creamchain-local", "creamchain-main", &ca);
        assert!(successor.is_successor_of(&first));
        assert!(!first.is_successor_of(&successor));
        assert!(!RevocationList::new().is_successor_of(&first));

        let mut tampered = successor;
        tampered.sequence -= 1;
        assert!(
            tampered
                .verify(&ca_id, &ca_pub, "creamchain-local", "creamchain-main")
                .is_err()
        );
    }

    #[test]
    fn authorized_validator_with_valid_cert_can_sign() {
        let (ca_id, ca_pub, ca) = setup();
        let identity = validator_identity(&ca, &ca_id);
        let revocations = RevocationList::new();
        assert!(
            can_sign_blocks(
                &identity,
                &ca_id,
                &ca_pub,
                "creamchain-local",
                "creamchain-main",
                &revocations,
                BlockAuthorizationContext {
                    now: 150,
                    height: 1,
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn observer_cannot_sign() {
        let (ca_id, ca_pub, ca) = setup();
        let mut identity = validator_identity(&ca, &ca_id);
        identity.role = NodeRole::Observer;
        let revocations = RevocationList::new();
        let err = can_sign_blocks(
            &identity,
            &ca_id,
            &ca_pub,
            "creamchain-local",
            "creamchain-main",
            &revocations,
            BlockAuthorizationContext {
                now: 150,
                height: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(err, AuthorizationError::RoleNotAllowed));
    }

    #[test]
    fn certificate_is_valid_before_effective_height_and_revoked_at_it() {
        let (ca_id, ca_pub, ca) = setup();
        let identity = validator_identity(&ca, &ca_id);
        let mut revocations = RevocationList::new();
        revocations
            .revoke(RevocationRecord {
                serial: "serial-1".into(),
                revoked_at: 120,
                effective_at_height: 5,
                reason: "compromised".into(),
            })
            .unwrap();

        assert!(
            can_sign_blocks(
                &identity,
                &ca_id,
                &ca_pub,
                "creamchain-local",
                "creamchain-main",
                &revocations,
                BlockAuthorizationContext {
                    now: 150,
                    height: 4,
                },
            )
            .is_ok()
        );
        assert!(matches!(
            can_sign_blocks(
                &identity,
                &ca_id,
                &ca_pub,
                "creamchain-local",
                "creamchain-main",
                &revocations,
                BlockAuthorizationContext {
                    now: 150,
                    height: 5,
                },
            ),
            Err(AuthorizationError::CertificateRevoked { .. })
        ));
    }

    #[test]
    fn revoked_certificate_is_rejected() {
        let (ca_id, ca_pub, ca) = setup();
        let identity = validator_identity(&ca, &ca_id);
        let mut revocations = RevocationList::new();
        revocations
            .revoke(RevocationRecord {
                serial: "serial-1".into(),
                revoked_at: 120,
                effective_at_height: 1,
                reason: "compromised".into(),
            })
            .unwrap();
        let err = can_sign_blocks(
            &identity,
            &ca_id,
            &ca_pub,
            "creamchain-local",
            "creamchain-main",
            &revocations,
            BlockAuthorizationContext {
                now: 150,
                height: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(err, AuthorizationError::CertificateRevoked { .. }));
    }

    #[test]
    fn expired_certificate_is_rejected() {
        let (ca_id, ca_pub, ca) = setup();
        let identity = validator_identity(&ca, &ca_id);
        let revocations = RevocationList::new();
        let err = can_sign_blocks(
            &identity,
            &ca_id,
            &ca_pub,
            "creamchain-local",
            "creamchain-main",
            &revocations,
            BlockAuthorizationContext {
                now: 201,
                height: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(err, AuthorizationError::CertificateExpired));
    }

    #[test]
    fn untrusted_issuer_is_rejected() {
        let (ca_id, ca_pub, ca) = setup();
        let mut identity = validator_identity(&ca, &ca_id);
        if let Some(cert) = identity.certificate.as_mut() {
            cert.issuer_ca_id = "other-ca".into();
        }
        let err = can_sign_blocks(
            &identity,
            &ca_id,
            &ca_pub,
            "creamchain-local",
            "creamchain-main",
            &RevocationList::new(),
            BlockAuthorizationContext {
                now: 150,
                height: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(err, AuthorizationError::UntrustedIssuer { .. }));
    }

    #[test]
    fn tampered_ca_signature_is_rejected() {
        let (ca_id, ca_pub, ca) = setup();
        let mut identity = validator_identity(&ca, &ca_id);
        if let Some(cert) = identity.certificate.as_mut() {
            cert.ca_signature = "00".repeat(64);
        }
        let err = can_sign_blocks(
            &identity,
            &ca_id,
            &ca_pub,
            "creamchain-local",
            "creamchain-main",
            &RevocationList::new(),
            BlockAuthorizationContext {
                now: 150,
                height: 1,
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            AuthorizationError::InvalidCertificateSignature(_)
        ));
    }
}
