# Changelog

## 0.1.1 - release candidate

- Pin network identity and deterministic genesis in a versioned manifest.
- Validate CA-issued proposer certificates and Ed25519 transaction signatures; support signed revocation lists with height-based activation and rollback checks.
- Add TLS 1.3 mutual authentication, bounded paged sync, and a separate CA publication service with manual CRL refresh.
- Preserve local history during sync; serialize concurrent state updates and save state atomically.
- Update the three-node Docker scenario for mTLS, including startup on Windows Docker Desktop.
- Add bilingual documentation, GitHub contribution templates, and CI for release and development branches.

### Compatibility and limits

This release does not promise compatibility with previous network protocol or state formats. Preserve your existing data; use a separate data directory for an incompatible local deployment and provision the correct manifest, keys, certificates, and CRL. See the [README](README.md) for the MVP scope and [Docker guide](docker/README.md) for provisioning requirements.
