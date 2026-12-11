# CReamChainCLI 0.1.1 - release notes draft

CReamChainCLI is the Rust node and CLI for CReamChain. This MVP focuses on running a small network with CA-authorized validators. It adds pinned network identity, signed block and transaction validation, mTLS, paged sync that preserves local history, and manual distribution of signed validator revocations.

To try it, follow the [local quick start](README.md) or provision a [three-node Docker network](docker/README.md). Nodes from earlier versions should not be assumed to interoperate. Back up old state and keep credentials out of Git and logs.

Signed transactions are records, not transfers of value. This release does not validate balances, prevent replay across history, or implement fees or issuance. It also does not provide consensus finality, automatic CRL freshness enforcement, or distributed denial-of-service protection.
