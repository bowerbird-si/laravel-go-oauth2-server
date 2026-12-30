# ADR 0001: Architecture and Package Boundaries

## Context

`laravel-go-oauth2-server` ports `league/oauth2-server` 9.5.0 (MIT) to Go and Laravel for Go v0.7.0 in tandem with `laravel-rust-oauth2-server`.

## Decisions

1. **Framework-free stdlib-only core (`oauth2server`)**:
   - The root package `github.com/bowerbird-si/laravel-go-oauth2-server` imports only the Go standard library (`TestRootPackageUsesStdlibOnly` enforces this).
   - No ORM or framework coupling in the core: storage is defined by small repository interfaces (`ClientRepository`, `ScopeRepository`, `AccessTokenRepository`, `RefreshTokenRepository`, `AuthCodeRepository`, `UserRepository`, `DeviceCodeRepository`) accepting `context.Context`.
   - Core HTTP integration targets standard `net/http` (`*http.Request`, `http.ResponseWriter`, `http.Handler`).

2. **Thin Laravel for Go v0.7.0 adapter (`laraveloauth2`)**:
   - Lives in subpackage `github.com/bowerbird-si/laravel-go-oauth2-server/laraveloauth2`.
   - Implements `laravel.Package` with `New(configure ...func(*Config))`, reading `OAUTH2_*` environment variables, registering services, middleware (`ResourceServer`, `RequireScopes`, `RequireAnyScope`, token/device endpoint helpers), and `DontFlash` sensitive fields.
   - Excluded from `GOARCH=386` tests via `kit.toml` (`test_386_exclude = ["./laraveloauth2/..."]`) because `go.laravel.com@v0.7.0/pagination` overflows 32-bit `int`, while the stdlib core builds and tests cleanly on 32-bit targets.

3. **Defuse v2.0 wire-compatible encryption**:
   - Auth codes and refresh tokens are encrypted using Defuse `php-encryption` v2.0 format (`0xDEF50200 || salt(32) || iv(16) || AES-256-CTR || HMAC-SHA256(32)`, hex-encoded) implemented directly with Go stdlib (`crypto/aes`, `crypto/cipher`, `crypto/hmac`, `crypto/sha256`, `crypto/hkdf`, `crypto/pbkdf2`).
   - Supports both 32-byte `DefuseKey` (`def00000...` ASCII-safe checksummed format, `HKDF-SHA256`) and password-derived keys (`SHA-256` prehash + 100,000-iteration `PBKDF2-HMAC-SHA256` + `HKDF-SHA256`), matching `league/oauth2-server` `CryptTrait` and sharing parity fixtures with the Rust port.

4. **Security-hardened defaults with explicit parity switches**:
   - PKCE `S256` is required for public clients by default; `plain` is disabled by default and enabled only via `WithAllowPlainCodeChallenge(true)`.
  - Authorization code replay closes the family through the required `TokenFamilyTracker` on the refresh repository and revokes tracked access and refresh tokens, including replacements.
   - Refresh token rotation (`RevokeRefreshTokens = true`) atomically consumes the old refresh token before revoking its access token. Replay also revokes the associated access token.
   - JWT algorithm is pinned (`RS256` by default; `none` and `HS*` always rejected); RSA keys require at least 2048 bits.
   - Token and code lifetimes are bounded with configurable maxima.
