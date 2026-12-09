# CReamChainCLI

Core node/CLI for the CryptoRust project.

## Status
Early scaffold. Architecture and protocol decisions are tracked in the workspace `CryptoBrief/` vault.

## Development
```powershell
cargo fmt
cargo clippy --all-targets --all-features -D warnings
cargo test
cargo run
```

## Testing policy
- Add/maintain unit tests alongside Rust code (`cargo test`).
- When minimal networking/node functionality exists, add local Docker-based integration tests for a network of 3+ nodes.
- Before running Docker tests, confirm Docker Desktop is running.
