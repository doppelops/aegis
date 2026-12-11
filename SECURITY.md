# Security Policy

## Supported versions

| Version | Supported |
| :--- | :---: |
| `0.5.x` | Yes |
| `< 0.5.0` | No (upgrade to the latest `0.5.x` release) |

## Reporting a vulnerability

Do not report security vulnerabilities through public GitHub issues.

Report suspected vulnerabilities privately using [GitHub Security Advisories](https://github.com/doppelops/aegis/security/advisories/new). Include:

- A description of the vulnerability and the affected component and version
- Minimal reproduction steps or a proof-of-concept
- Expected impact (such as `trusted_proxies` bypass, challenge or token forgery, memory exhaustion, or Control API auth bypass)

We aim to acknowledge reports within 48 hours and send an initial assessment within 5 business days.

## Security architecture

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the adversary model, key rotation behavior, and fail-open/fail-closed matrix.
