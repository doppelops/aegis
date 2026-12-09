# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.3.x` | Yes |
| `< 0.3.0` | No (please upgrade to the latest `0.3.x` release) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Report suspected vulnerabilities privately using [GitHub Security Advisories](https://github.com/doppelops/aegis/security/advisories/new).

Please include:
- A clear description of the vulnerability and affected component/version
- Minimal reproduction steps or a proof-of-concept
- Potential impact (e.g., bypass of `trusted_proxies`, challenge/token forgery, memory exhaustion, or Control API auth bypass)

We aim to acknowledge reports within **48 hours** and provide an initial assessment or remediation timeline within **5 business days**.

## Security Architecture

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for Aegis's documented adversary model, cryptographic key rotation design, and fail-open / fail-closed guarantees.
