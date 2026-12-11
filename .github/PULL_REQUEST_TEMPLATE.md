## Summary

- Describe the change.

## Related issue

Refs #

## Validation

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --locked --offline`
- [ ] `cargo clippy --all-targets --all-features --locked --offline -- -D warnings`
- [ ] `git diff --check`
- [ ] Docker tests run, or not applicable

## Security and compatibility

- [ ] No secrets, private keys, certificates with private material, or provisioning files are included.
- [ ] Network protocol, state format, genesis, certificates, revocations, or CLI behavior changes are documented.
- [ ] Tests cover new security-sensitive behavior and failure paths.
- [ ] Documentation and release notes are updated if needed.

## Migration / operator impact

- Describe the change.
