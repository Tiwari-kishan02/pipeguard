# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **PipeGuard**, please **do not** open a public GitHub issue with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository:
- https://github.com/Tiwari-kishan02/pipeguard/security/advisories/new

Please include:
1. A clear description of the vulnerability and potential impact.
2. Steps to reproduce (using dummy/test values only — never real secrets).
3. Any suggested fix or mitigation.

## Supported Versions

Only the latest deployment from the `main` branch (`https://pipeguard.kishantech.me`) is actively maintained and patched.

## Core Security Guarantees

- **Static analysis only:** PipeGuard never executes, imports, or installs code from scanned repositories.
- **No raw secrets stored:** Detected secrets are masked before storage or display.
- **Fernet token encryption:** GitHub OAuth access tokens are encrypted at rest with Fernet.
- **Least-privilege PRs:** Write scope (`public_repo` / `repo`) is requested only after explicit opt-in, and auto-fix PRs never touch the default branch.
