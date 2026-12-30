# Security

Review the security controls enforced by `laravel-go-oauth2-server`, the trust boundaries it defends, and the operational controls your application must still provide.

## What this package enforces

- **Exact redirect URI matching:** Non-loopback redirect URIs require exact byte-for-byte equality. Only RFC 8252 Section 7.3 loopback URIs (`http://127.0.0.1[:port]/...` and `http://[::1][:port]/...`) allow port variation, with no userinfo or fragment allowed.
- **No open redirects:** Client identity and redirect URIs are validated before scope checks or user approval. Errors before redirect validation return direct JSON responses, and unsafe schemes or CR/LF characters are refused.
- **PKCE S256 by default:** Public clients must use PKCE `S256`. `plain` is disabled by default (`WithAllowPlainCodeChallenge(false)`). Sending a `code_verifier` for a code issued without a `code_challenge` is rejected to block downgrade attacks.
- **Single-use authorization codes with replay revocation:** Codes are consumed atomically before tokens are minted. Replaying a used code returns `invalid_grant` and revokes access and refresh tokens previously issued for that code.
- **Refresh token rotation:** `RevokeRefreshTokens` defaults to `true`, claiming the old refresh token before revoking its access token. Replaying a revoked refresh token also revokes its associated access token, and refresh requests cannot escalate scopes.
- **Pinned asymmetric JWT verification:** `BearerTokenValidator` pins a single asymmetric algorithm (`RS256` default; `ES256`/`ES384`/`ES512` supported with matching curves). `alg: "none"`, symmetric `HS*` algorithms, `crit` headers, duplicate JSON keys, oversized tokens, and RSA keys under 2048 bits are rejected.
- **Constant-time comparisons:** `crypto/subtle.ConstantTimeCompare` and `hmac.Equal` are used for PKCE verifiers, Defuse MACs and checksums, and `ConstantTimeEqual`.
- **Authenticated encryption:** Auth codes and refresh tokens use Defuse v2.0 encrypt-then-MAC (`AES-256-CTR` + `HMAC-SHA256`) with bounded input size before decoding or PBKDF2 derivation.
- **Secret redaction and `DontFlash`:** `CryptKey`, `EncryptionKey`, and `laraveloauth2.Config` redact key material in `fmt`, `slog`, and JSON output. `laraveloauth2.Package` registers `client_secret`, `password`, `code`, `code_verifier`, `refresh_token`, `device_code`, and `access_token` in Laravel's `DontFlash` list.
- **Bounded token and code lifetimes:** Non-positive and excessive TTLs are rejected at configuration time.
- **Device flow rate limits:** `DeviceCodeGrant` enforces `retryInterval` and increases the interval by 5 seconds on `slow_down` per RFC 8628 Section 3.5.

## What your application must still enforce

1. **TLS everywhere:** Serve authorization, token, device, and protected API endpoints exclusively over HTTPS.
2. **CSRF and authenticated consent:** Protect the authorization approval endpoint with session authentication and CSRF tokens, and display the client name and requested scopes clearly to the user.
3. **Endpoint rate limiting:** Apply HTTP rate limits to `/oauth/token`, `/oauth/device`, and the user-code verification form to prevent brute-force attacks.
4. **Durable repositories:** Replace `MemoryStore` with durable storage in production. Implement `AuthCodeConsumer` and `TokenFamilyTracker` so single-use consumption and replay revocation hold across replicas and restarts.
5. **Constant-time client secret and password checks:** Hash client secrets and user passwords (for example with bcrypt or Argon2id) or compare fixed-length secrets with `oauth2server.ConstantTimeEqual`.
6. **Avoid legacy grants:** Keep `PasswordGrant` and `ImplicitGrant` disabled unless migrating legacy clients.

## Threat model and vulnerability reports

- Read the full threat model in [design/threat-model.md](../design/threat-model.md).
- Report security issues privately via GitHub Private Vulnerability Reporting as described in [SECURITY.md](../SECURITY.md).

## Shared storage

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `RecordTokens` and `CloseFamily` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `RevokeFamilyOnReuse` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `DecideDeviceCode` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `PollDeviceCode` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.

## Distinguish machine and user access

Client credentials put the client ID in the subject, as in PHP. `AuthenticatedToken.IsClientToken()` checks whether those IDs match. Keep client and user IDs in separate namespaces. If they can overlap, equality cannot establish the grant type. Check trusted issuance records before authorizing a user action.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.
