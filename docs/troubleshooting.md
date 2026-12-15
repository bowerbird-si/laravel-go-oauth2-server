# Troubleshooting

Diagnose and resolve common setup, key loading, PKCE, refresh token, device polling, and resource server errors.

## Common failures

### `invalid_request`: `Code challenge method must be one of \`S256\``

- **Cause:** A client sent `code_challenge_method=plain` or omitted `code_challenge_method`. By default `AuthCodeGrant` enforces `S256`.
- **Fix:** Upgrade the client to use `S256`. If legacy `plain` clients must be supported temporarily, pass `oauth2.WithAllowPlainCodeChallenge(true)` or set `OAUTH2_ALLOW_PLAIN_PKCE=true`.

### `invalid_client` on `/oauth/authorize` instead of a redirect error

- **Cause:** `client_id` is unknown, `redirect_uri` does not exactly match a registered URI, or the client has multiple registered redirect URIs and omitted `redirect_uri`.
- **Fix:** Register the exact callback URI (including scheme, port, and path; only `http://127.0.0.1` and `http://[::1]` ignore port). The server intentionally returns HTTP 401 JSON instead of redirecting to prevent open redirects.

### `unauthorized_client` when client credentials are valid

- **Cause:** `Client.SupportsGrantType(grantType)` returned `false` for the requested grant.
- **Fix:** Add the grant identifier (for example `authorization_code` or `refresh_token`) to `ClientEntity.AllowedGrants` or leave `AllowedGrants` empty to permit all enabled server grants.

### `invalid cryptographic key` when loading an RSA private key

- **Cause:** The key is smaller than 2048 bits, uses an unsupported type such as DSA, lacks a required passphrase (`WithPassphrase`), or violates `WithStrictKeyPermissions(true)` on Unix.
- **Fix:** Generate an RSA 2048-bit (or stronger) or ECDSA P-256/P-384/P-521 key, pass `WithPassphrase` for encrypted PKCS#8/PEM keys, and set key file mode to `0600` or `0400`.

### `access_denied`: `Access token could not be verified` on `ResourceServer`

- **Cause:** The JWT was signed with a different key, uses a mismatched algorithm, expired, has an `nbf`/`iat` ahead of the resource server clock, or lacks an `exp` claim when `RequireExpiration` is enabled.
- **Fix:** Confirm the resource server uses the matching public key and pinned algorithm (`RS256` by default). For minor clock drift between servers, configure `oauth2.WithResourceLeeway(5 * time.Second)` or `OAUTH2_LEEWAY=5s`.

### `slow_down` during RFC 8628 device polling

- **Cause:** The device client polled `/oauth/token` before `interval` seconds elapsed since the previous pending poll.
- **Fix:** Wait at least `interval` seconds (default 5) and add 5 seconds to the wait interval each time `slow_down` is received.

### `invalid_grant`: `Authorization code has been revoked` on retry

- **Cause:** Authorization codes are single-use. Retrying a network-interrupted exchange replays the code, which rejects the request and revokes tokens issued on the first redemption.
- **Fix:** Start a new authorization flow. Do not automatically retry `authorization_code` token exchanges on ambiguous client timeouts without checking whether a token was already stored.

## Frequently asked questions

**Why does `laraveloauth2` stay separate from the root package?**
The root `oauth2server` package imports only the Go standard library so it works in any Go service, has zero ORM coupling, and builds cleanly on 32-bit `GOARCH=386` targets. The `laraveloauth2` subpackage adds Laravel for Go v0.3.0 configuration, middleware, and `DontFlash` wiring.

**Should I use `GenerateDefuseKey` or `NewEncryptionKeyFromPassword`?**
Prefer a 32-byte key (`GenerateDefuseKey` / `ParseDefuseKey`). Password keys run 100,000 iterations of PBKDF2-HMAC-SHA256 on every encrypt and decrypt call, which adds CPU latency under load.
