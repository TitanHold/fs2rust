# Security Policy

## Supported Versions

Active Alpha releases follow GUAP Policy G10 Git tags (latest tagged release: `2026.12.20-a307`).

| Version | Supported |
| :--- | :--- |
| `0.1.x` | :white_check_mark: |

Security of inspected filesystem artifacts, path-traversal/object-namespace guards, and read-only default execution are top priorities for `fs2rust`.


## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

1. **Primary Channel — GitHub Private Vulnerability Reporting:**  
   Open the **Security** tab on [`TitanHold/fs2rust`](https://github.com/TitanHold/fs2rust/security/advisories/new) and select **Report a vulnerability** to submit a private advisory directly to maintainers.
2. **Secondary Channel — Email:**  
   If Private Vulnerability Reporting is unavailable, email **security@titanhold.ca** with:
   - Affected repository name, commit SHA (64-character SHA-256) or release tag
   - Clear description of the issue and potential impact
   - Minimal steps or proof-of-concept to reproduce
   - Any suggested remediation or patches
3. **Direct Messaging:**  
   Message **+1 (437) 332-1211** via **Telegram ([TitanHoldCA](https://t.me/TitanHoldCA))** or **Signal**.

## Scope & Response Expectations

- We aim to acknowledge vulnerability reports within **72 hours** and provide an initial assessment once reproduced.
- Please allow reasonable time for investigation and remediation before public disclosure.
- Security fixes are shipped alongside automated verification checks and SHA-256 provenance metadata.
