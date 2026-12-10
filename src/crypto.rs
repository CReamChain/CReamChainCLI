use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidHex(String),
    InvalidKeyLength { expected: usize, actual: usize },
    InvalidKey(String),
    InvalidSignature(String),
    SignatureVerificationFailed,
    Randomness(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHex(e) => write!(f, "invalid hex: {e}"),
            Self::InvalidKeyLength { expected, actual } => {
                write!(f, "invalid key length: expected {expected}, got {actual}")
            }
            Self::InvalidKey(e) => write!(f, "invalid key: {e}"),
            Self::InvalidSignature(e) => write!(f, "invalid signature: {e}"),
            Self::SignatureVerificationFailed => write!(f, "signature verification failed"),
            Self::Randomness(e) => write!(f, "randomness error: {e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

pub fn sha256_hex_str(input: &str) -> String {
    sha256_hex(input.as_bytes())
}

/// Encode the domain and each field as an eight-byte big-endian length followed by bytes.
pub(crate) fn canonical_payload(domain: &[u8], fields: &[Vec<u8>]) -> Vec<u8> {
    let mut payload = Vec::new();
    append_canonical_field(&mut payload, domain);
    for field in fields {
        append_canonical_field(&mut payload, field);
    }
    payload
}

fn append_canonical_field(payload: &mut Vec<u8>, field: &[u8]) {
    payload.extend_from_slice(&(field.len() as u64).to_be_bytes());
    payload.extend_from_slice(field);
}

pub fn random_bytes_32() -> Result<[u8; 32], CryptoError> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| CryptoError::Randomness(e.to_string()))?;
    Ok(buf)
}

pub fn generate_signing_key() -> Result<SigningKey, CryptoError> {
    Ok(SigningKey::from_bytes(&random_bytes_32()?))
}

pub fn signing_key_to_hex(key: &SigningKey) -> String {
    hex::encode(key.to_bytes())
}

pub fn verifying_key_to_hex(key: &VerifyingKey) -> String {
    hex::encode(key.to_bytes())
}

pub fn signing_key_from_hex(s: &str) -> Result<SigningKey, CryptoError> {
    let bytes = decode_hex_fixed::<32>(s)?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn verifying_key_from_hex(s: &str) -> Result<VerifyingKey, CryptoError> {
    let bytes = decode_hex_fixed::<32>(s)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| CryptoError::InvalidKey(e.to_string()))
}

pub fn sign_payload_hex(signing_key: &SigningKey, payload: &[u8]) -> String {
    let sig: Signature = signing_key.sign(payload);
    hex::encode(sig.to_bytes())
}

pub fn verify_payload_hex(
    verifying_key_hex: &str,
    payload: &[u8],
    signature_hex: &str,
) -> Result<(), CryptoError> {
    let vk = verifying_key_from_hex(verifying_key_hex)?;
    let sig_bytes = decode_hex_fixed::<64>(signature_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(payload, &sig)
        .map_err(|_| CryptoError::SignatureVerificationFailed)
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], CryptoError> {
    let raw = hex::decode(s).map_err(|e| CryptoError::InvalidHex(e.to_string()))?;
    if raw.len() != N {
        return Err(CryptoError::InvalidKeyLength {
            expected: N,
            actual: raw.len(),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let sk = generate_signing_key().unwrap();
        let vk_hex = verifying_key_to_hex(&sk.verifying_key());
        let payload = b"hello";
        let sig = sign_payload_hex(&sk, payload);
        assert!(verify_payload_hex(&vk_hex, payload, &sig).is_ok());
    }

    #[test]
    fn verify_fails_on_tampered_payload() {
        let sk = generate_signing_key().unwrap();
        let vk_hex = verifying_key_to_hex(&sk.verifying_key());
        let sig = sign_payload_hex(&sk, b"hello");
        let err = verify_payload_hex(&vk_hex, b"hello2", &sig).unwrap_err();
        assert!(matches!(err, CryptoError::SignatureVerificationFailed));
    }

    #[test]
    fn sha256_is_stable() {
        assert_eq!(sha256_hex_str("abc"), sha256_hex_str("abc"));
        assert_ne!(sha256_hex_str("abc"), sha256_hex_str("abcd"));
    }
}
