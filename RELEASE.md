# Release workflow

This document describes the CReamChainCLI release and maintenance workflow.

## Branches

- `master` - stable published line.
- `dev` - integration line for the next release.
- `release/0.1.1` - stabilization branch for the 0.1.1 release.
- `fix/0.1.1-*` - maintenance branches based on `release/0.1.1` after the release.
- `feature/*` and `chore/*` - task branches based on the current `dev`.

The repository workflow uses Pull Requests. Do not push directly to `master` or `dev`. Enable branch protection with required CI checks and at least one review.

## Preparing 0.1.1

1. Confirm that `dev` contains the agreed MVP scope and that the working tree is clean.
2. Create `release/0.1.1` from `dev`.
3. Update `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, and release notes to `0.1.1`.
4. Review the release candidate on the release branch.
5. Run the full CI-equivalent checks locally.
6. Open a PR from `release/0.1.1` to `master` and wait for required checks and review.
6. Create the signed release tag only after the PR is merged and the user has approved the tag.
7. Synchronize `dev` with the released state through a separate PR.

## Maintenance fixes

For a bug found after release:

1. Create `fix/0.1.1-<short-name>` from `release/0.1.1`.
2. Add or update a regression test.
3. Run the required CI checks and document security or protocol impact.
4. Open a PR to `release/0.1.1`.
5. After approval, release the next patch version, such as `0.1.1.1`, if the project versioning decision uses patch releases.
6. Port the fix to `dev` through a separate PR when it applies there.

Do not rewrite release history. All release commits and tags must be GPG-signed according to the workspace policy.
