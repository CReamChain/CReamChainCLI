# Security policy

## Supported versions

Security fixes are currently provided for the latest `dev` and the latest published release line. Check the repository releases and branches before reporting a vulnerable version.

## Reporting a vulnerability

Do not open a public issue for an undisclosed vulnerability. Send a private report through the repository's GitHub Security Advisories page:

https://github.com/CReamChain/CReamChainCLI/security/advisories/new

If private reporting is unavailable, contact the repository maintainers through a trusted private channel and include only the minimum necessary details. Do not send private keys, credentials, full state files, or secret provisioning material.

Please include:

- affected commit, release, or branch;
- operating system and deployment context;
- minimal reproduction or a precise description of the attack;
- impact, prerequisites, and whether the issue affects confidentiality, integrity, or availability;
- any proposed mitigation.

Please allow maintainers time to reproduce, develop a fix, and coordinate disclosure. Do not test against infrastructure that you do not own or have permission to assess.

## Scope notes

CReamChainCLI currently has explicit MVP limitations: no consensus finality or fork choice, no account balance/transfer execution, manual CRL refresh, and no distributed DDoS protection. A security report should distinguish an implementation defect from a documented out-of-scope limitation.
