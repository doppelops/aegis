# ADR-0016: Console multi-user authentication, RBAC, and OIDC

## Status

Accepted (2026-12-09). Password accounts and `read-only` / `admin` RBAC implemented in Phase D1a; OIDC in Phase D1b; WebAuthn passkeys reserved for Phase D2.

## Context

`aegis-ui` previously supported only a single shared operator password (`AEGIS_UI_PASSWORD`), mapping every signed-in browser session to full write access (`POST /api/v1/decisions`, `PUT /api/v1/config`). Teams operating Aegis need:

- Distinct `admin` and `read-only` operator roles so viewers can inspect dashboards, live events, and diagnostics without modifying live bans or rules.
- Support for per-user password hashes stored hashed at rest, alongside optional OpenID Connect (OIDC) SSO while keeping LAN HTTP single-password login working without HTTPS.

## Decision

Follow accepted standards and standard Go libraries rather than custom formats:

1. **Password hashing (`golang.org/x/crypto`):**
   - Generate and verify RFC 9106 Argon2id hashes encoded in standard PHC string format (`$argon2id$v=19$m=65536,t=3,p=1$...`) via `aegis-ui hash-password`, with `$2a$`/`$2b$`/`$2y$` bcrypt compatibility for existing hashes.
   - Preserve `AEGIS_UI_PASSWORD` / `_FILE` (implicit `admin`) and add `AEGIS_UI_READONLY_PASSWORD` / `_FILE` (implicit `read-only`) for simple zero-file deployments.
2. **OpenID Connect (`github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2`):**
   - Standard Authorization Code Flow with PKCE (`S256`), signed `HttpOnly` single-use `state` + `nonce` + PKCE verifier cookie, and ID Token signature/claims verification.
   - Non-loopback OIDC `issuer_url` and `redirect_url` require `https://`. Role assignment requires either `email_verified: true` matching an allowlist, a configured group claim match, or explicit `default_role: read-only` (default empty fails closed). Setting `default_role: read-only` with a public identity provider (such as Google) allows any account at that provider to view Console events, IPs, and config.
3. **Server-side RBAC and isolated sessions (`aegis-ui`):**
   - Session cookies carry HMAC-SHA256 authenticated claims (`id`, `epoch`, `ue`, `exp`, `user`, `role`, `via`) with `SameSite=Strict` (short-lived OIDC state cookies use `SameSite=Lax` for IdP redirects). Logout revokes only that session's `id` and cancels its open SSE streams; per-user epoch rotation prevents a read-only user from revoking admin sessions on overflow.
   - Requests authenticated as `read-only` are restricted in `aegis-ui` before proxying: only `GET`, `HEAD`, and read-only diagnostic `POST /api/v1/explain` are permitted, and `GET /api/v1/capabilities` masks `writable` and `config_writable` to `false`.
4. **WebAuthn passkeys (`github.com/go-webauthn/webauthn`, Phase D2):**
   - Optional FIDO2/WebAuthn passkeys bound strictly to local accounts configured in `aegis-ui` (never issued to federated OIDC sessions, preventing passkeys from outliving IdP offboarding).
   - Requires resident/discoverable keys and User Verification (`UV`, PIN/biometric) so login endpoints reveal no `allowCredentials` per username and tap-only (`UP`-only) assertions are rejected.
   - Credential records strip attestation certificates/blobs, restrict transports to standard WebAuthn enums, enforce a 2 MiB store cap before atomic `0600` writes, resolve the user's current live account and role on login, reject regressed nonzero signature counters (`CloneWarning`), and reuse `SameSite=Strict` rate-limited sessions. Passkey additions and deletions are logged; operators revoke compromised credentials from the Console or by removing entries from `passkeys.json`, which is re-read when it changes (and remove stale entries before reusing a deleted local username).
   - Adding a passkey asks for the account password again, and each passkey is tied to the password hash it was added under: changing the password removes the account's passkeys at the next start.

## Consequences

- `ui/server/go.mod` stays separate from the root `aegis` server module (`github.com/doppelops/aegis`), so the proxy binary gains zero auth/UI dependencies.
- OIDC and WebAuthn require an HTTPS origin outside loopback; plain password authentication continues to operate over LAN HTTP.
