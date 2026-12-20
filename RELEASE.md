# Release workflow

This document describes the CReamChainCLI release and maintenance workflow.

## Branches

- `master` - stable published line.
- `dev` - integration line for the next release.
- `release/0.1.1` - previous 0.1.1 release line.
- `release/0.1.2` - current 0.1.2 release line.
- `fix/0.1.1-*` and `fix/0.1.2-*` - maintenance branches for their respective releases.
- Task branches are based on the current `dev` or the relevant maintenance line.

Use Pull Requests and required CI. Do not push directly to `master` or `dev`. Protect both branches with required CI checks and review.

## Preparing a release

1. Confirm that `dev` contains the agreed release scope and that the working tree is clean.
2. Create `release/<version>` from the current `dev` and keep it after publication for maintenance.
3. Update `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, and release notes on the release branch. Record the release-branch creation date in the version's changelog heading.
4. Run the full CI-equivalent checks locally and verify integrations against the exact dependency revisions.
5. Open a PR from `release/<version>` to `master`; wait for checks, review, and user-confirmed merge.
6. Create and push a GPG-signed annotated `v<version>` tag on the merge commit in `master`, then publish the GitHub Release.
7. The user opens a separate PR from `master` to `dev` to retain the published release in the integration line.
8. Keep `release/<version>` until the user explicitly decides to delete it.

## Maintenance fixes

For a bug found after release:

1. Create `fix/<version>-<short-name>` from `release/<version>`.
2. Add or update a regression test.
3. Run the required CI checks and document security or protocol impact.
4. Open a PR to `release/<version>`.
5. Port the fix to `dev` through a separate PR when applicable.

Do not rewrite release history. All release commits and tags must be GPG-signed according to the workspace policy.
