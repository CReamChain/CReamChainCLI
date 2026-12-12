# Release workflow

This document describes the CReamChainCLI release and maintenance workflow.

## Branches

- `master` - stable published line.
- `dev` - integration line for the next release.
- `release/0.1.1` - previous 0.1.1 maintenance line.
- `release-0.1.2` - stabilization branch created from published `master` after the 0.1.2 release.
- `fix/0.1.1-*` and `fix/0.1.2-*` - maintenance branches for their respective release lines.
- Task branches are based on the current `dev` or the relevant maintenance line.

Use Pull Requests and required CI. Do not push directly to `master` or `dev`. Protect both branches with required CI checks and review.

## Preparing 0.1.2

1. Confirm that `dev` contains the agreed account-state and transfer scope and that the working tree is clean.
2. Update `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, and release notes to `0.1.2` on an approved task branch.
3. Run the full CI-equivalent checks locally and verify compatibility with the Wallet integration APIs.
4. Open a PR to `master`; wait for required checks, review, and user-confirmed merge.
5. Synchronize the released commit into `dev` through a separate PR. Do not push or merge directly into either protected branch.
6. After both PRs are merged, create and push a GPG-signed annotated `v0.1.2` tag on the actual release commit in `master`, then publish the GitHub Release.
7. Create `release-0.1.2` from the published `master` commit and push it as a separate stabilization branch.
8. Pin CReamWallet to the immutable CLI 0.1.2 revision or tag and verify a clean build without a sibling checkout.

## Maintenance fixes

For a bug found after release:

1. Create `fix/0.1.2-<short-name>` from `release-0.1.2`.
2. Add or update a regression test.
3. Run the required CI checks and document security or protocol impact.
4. Open a PR to `release-0.1.2`.
5. Port the fix to `dev` through a separate PR when applicable.

Do not rewrite release history. All release commits and tags must be GPG-signed according to the workspace policy.
