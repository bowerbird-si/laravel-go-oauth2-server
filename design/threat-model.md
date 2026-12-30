# Threat Model: `laravel-go-oauth2-server`

This document describes the trust boundaries, attacker capabilities, security controls, and residual responsibilities for `github.com/bowerbird-si/laravel-go-oauth2-server` (a Go port of `league/oauth2-server` 9.5.0).

## Assets

1. **Asymmetric signing private key (`CryptKey`)**: signs JWT access tokens. Compromise allows forging arbitrary access tokens for any client, user, and scope.
2. **Symmetric encryption key or password (`EncryptionKey`)**: authenticates and encrypts authorization code and refresh token payloads using the Defuse v2.0 format (`AES-256-CTR` + `HMAC-SHA256` with `HKDF-SHA256` and, for password keys, `PBKDF2-HMAC-SHA256`). Compromise allows forging auth codes or refresh tokens.
3. **Client credentials (`client_secret`)**: authenticates confidential clients at token and device endpoints.
4. **Authorization codes, refresh tokens, device codes, and access tokens**: grant bearer access to protected resources or mint new tokens.
5. **User identities and granted scopes**: determine what a bearer token authorizes on resource servers.

## Trust Boundaries

| Boundary | Untrusted input | Trusted boundary |
| --- | --- | --- |
| Authorization endpoint | `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method` | Registered `Client`, `ScopeRepository`, `RedirectURIValidator`, authenticated user session |
| Token endpoint | `Authorization` header (Basic), form body (`grant_type`, `client_id`, `client_secret`, `code`, `redirect_uri`, `code_verifier`, `refresh_token`, `username`, `password`, `device_code`, `scope`) | `ClientRepository`, `AuthCodeRepository`, `RefreshTokenRepository`, `AccessTokenRepository`, `UserRepository`, `DeviceCodeRepository`, `EncryptionKey`, `CryptKey` |
| Device authorization endpoint | `client_id`, `scope` | `ClientRepository`, `ScopeRepository`, `DeviceCodeRepository` |
| Resource server | `Authorization: Bearer <jwt>` header | `CryptKey` (public key), pinned `Algorithm`, `AccessTokenRepository` revocation check |

## Threats and Mitigations

### 1. Open Redirects and Redirect URI Confusion
- **Threat:** An attacker supplies a crafted `redirect_uri` (prefix match, subdomain takeover, userinfo confusion `http://127.0.0.1@evil.example`, CRLF header injection, or `javascript:`/`data:` URI) to steal authorization codes or implicit tokens, or trigger open redirects on authorization errors.
- **Mitigation:**
  - `ExactRedirectURIValidator` requires exact string equality for all non-loopback URIs. No prefix, glob, or path-normalization matching is performed.
  - Loopback URIs follow RFC 8252 §7.3 strictly: only `http://127.0.0.1[:port]/...` and `http://[::1][:port]/...` allow port variation; scheme, literal loopback host, path, and query must match an exact registered loopback URI, with no userinfo and no fragment.
  - `client_id` and `redirect_uri` are always validated before scope validation or user approval. Errors before redirect validation are returned as direct JSON responses, never 302 redirects.
  - `RedirectResponse` and `ServerError.WriteHTTPResponse` reject CR/LF, NUL, and unsafe or malformed redirect targets.

### 2. Authorization Code Interception and PKCE Downgrade
- **Threat:** A public client or attacker intercepts an authorization code, strips `code_challenge`, downgrades to `plain`, or omits `code_verifier`.
- **Mitigation:**
  - `AuthCodeGrant` requires PKCE (`code_challenge`) for all public clients by default (`RequireCodeChallengeForPublicClients = true`).
  - Only `S256` is accepted by default (`AllowPlainCodeChallenge = false`). `plain` requires an explicit opt-in switch (`WithAllowPlainCodeChallenge(true)`).
  - Code verifier and challenge syntax are validated against RFC 7636 (`^[A-Za-z0-9\-._~]{43,128}$`).
  - `code_verifier` comparison uses `crypto/subtle.ConstantTimeCompare`.
  - Sending `code_verifier` when the auth code has no `code_challenge` is rejected to block downgrade attacks.

### 3. Authorization Code Replay and Concurrent Redemption
- **Threat:** An attacker replays a captured authorization code, or races two concurrent token requests with the same code.
- **Mitigation:**
  - Auth codes are single-use. Redemption atomically marks the code consumed (via the required `AuthCodeConsumer`) before issuing tokens.
  - Authorization code replay closes the family through the required `TokenFamilyTracker` on the refresh repository and revokes tracked access and refresh tokens, including replacements.

### 4. Refresh Token Replay, Theft, and Scope Escalation
- **Threat:** An attacker reuses a rotated refresh token, races refresh calls, uses a refresh token belonging to another client, or requests additional scopes during refresh.
- **Mitigation:**
  - Refresh token rotation is enabled by default (`RevokeRefreshTokens = true`): the repository atomically consumes the refresh token and the server revokes the previous access token before issuing replacements.
  - Replaying a revoked refresh token returns `invalid_grant` and also revokes the associated `access_token_id`.
  - `client_id` in the decrypted refresh token payload must match the authenticated client; mismatches emit `refresh_token.client.failed` and fail.
  - Requested scopes during refresh must be a subset of the scopes encoded in the original refresh token; any added scope returns `invalid_scope`.

### 5. JWT Algorithm Confusion, `alg: none`, and Token Forgery
- **Threat:** An attacker crafts a JWT with `alg: "none"`, switches `RS256` to `HS256` using the RSA public key as an HMAC secret, supplies `crit` extensions, sends oversized tokens to exhaust CPU/memory, or uses weak RSA keys.
- **Mitigation:**
  - `BearerTokenValidator` pins a single asymmetric algorithm (default `RS256`). `alg: "none"` and all symmetric `HS*` algorithms are unconditionally rejected.
  - Protected header `alg` must match the pinned algorithm and key type before signature verification runs.
  - Any `crit` header parameter is rejected.
  - Compact JWT size is bounded (`DefaultMaxTokenBytes = 16 KiB`), strict unpadded base64url is enforced, and RSA keys below 2048 bits are rejected.
  - Non-empty `jti`, `sub` and a non-empty first audience are required. Temporal claims (`exp`, `nbf`, `iat`) are checked against an injectable clock with optional non-negative leeway; `jti` revocation is checked via `AccessTokenRepository.IsAccessTokenRevoked`.

### 6. Encrypted Payload Tampering and CPU DoS
- **Threat:** An attacker submits tampered or huge hex strings as `code` or `refresh_token` to trigger padding/MAC oracles or expensive PBKDF2 loops.
- **Mitigation:**
  - Defuse v2.0 payloads are authenticated with encrypt-then-MAC (`HMAC-SHA256` verified with `hmac.Equal` before `AES-256-CTR` decryption).
  - Input length is bounded (`DefaultMaxEncryptedTokenBytes = 16 KiB`) before hex decoding or PBKDF2 derivation.
  - Using a 32-byte `DefuseKey` (`HKDF-SHA256` only) is recommended over password-derived encryption keys for high-throughput servers.

### 7. Timing Side Channels
- **Threat:** Variable-time comparisons leak client secrets, PKCE verifiers, or MACs.
- **Mitigation:**
  - `crypto/subtle.ConstantTimeCompare` is used for PKCE `S256` and `plain` verifiers, Defuse key checksums, and built-in client secret comparison helpers.
  - `hmac.Equal` is used for all Defuse HMAC checks.
  - Applications implementing custom `ClientRepository.ValidateClient` must compare stored secrets or password hashes in constant time.

### 8. Secret Leakage in Logs, Errors, and Session Flash
- **Threat:** Private keys, passphrases, encryption keys, client secrets, or tokens leak via `fmt`, `slog`, JSON marshaling, error strings, or Laravel flashed form inputs.
- **Mitigation:**
  - `CryptKey`, `EncryptionKey` and `laraveloauth2.Config` redact fmt, slog and JSON output. Keep raw fields, events, requests and responses out of logs.
  - Use the public OAuth error response. Keep internal causes and application-supplied error text private.
  - The Laravel adapter (`laraveloauth2`) registers `client_secret`, `password`, `code`, `code_verifier`, `refresh_token`, `device_code`, and `access_token` in `web.Errors{DontFlash: ...}`.

### 9. Unbounded Token and Code Lifetimes
- **Threat:** Misconfiguration issues tokens or codes with zero, negative, or multi-decade lifetimes.
- **Mitigation:**
  - `AuthorizationServer` and grants reject non-positive TTLs and enforce configurable upper bounds (defaults: access token 30 days, refresh token 365 days, auth code 1 hour, device code 1 hour).

### 10. Device Authorization Polling Abuse (RFC 8628)
- **Threat:** A device polls the token endpoint aggressively or attempts to brute-force user codes.
- **Mitigation:**
  - `DeviceCodeGrant` enforces `retryInterval` (minimum 1 second, default 5 seconds), updates `LastPolledAt` on every pending poll, and returns `slow_down` when polled too early.
  - Device codes are consumed before issuance and expire after the Unix second of `Expiry`.

### 11. Legacy Grants (`PasswordGrant`, `ImplicitGrant`)
- **Threat:** Legacy OAuth 2.0 grants expose user credentials to clients (`password`) or leak access tokens in URLs/browser history (`implicit`).
- **Mitigation:**
  - Neither grant is enabled by default; callers must explicitly register them.
  - Both are clearly documented as legacy and discouraged in Go doc comments, README, and user docs (prefer Authorization Code + PKCE).

## Application Responsibilities

Applications using this package must still enforce:
- HTTPS (TLS) on all authorization, token, device, and resource endpoints;
- CSRF protection and authenticated user consent on the authorization approval screen;
- HTTP-level rate limiting on `/oauth/token`, `/oauth/device`, and user-code verification endpoints;
- Constant-time secret verification (or bcrypt/argon2 password hashing) in custom `ClientRepository` and `UserRepository` implementations;
- Persistent storage of revoked token IDs and auth-code token lineage across process restarts and multiple server replicas.

## Storage and request limits

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `RecordTokens` and `CloseFamily` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `RevokeFamilyOnReuse` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `DecideDeviceCode` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `PollDeviceCode` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.
