# Migrating from PHP

Map classes, methods, repositories, events, and encrypted payloads from PHP `league/oauth2-server` 9.5.0 to `laravel-go-oauth2-server`.

## Class and method mapping

| PHP (`League\OAuth2\Server`) | Go (`oauth2server` / `laraveloauth2`) |
| --- | --- |
| `AuthorizationServer` | `oauth2server.AuthorizationServer` (`NewAuthorizationServer`) |
| `ResourceServer` | `oauth2server.ResourceServer` (`NewResourceServer`) |
| `CryptKey` | `oauth2server.CryptKey` (`NewCryptKey`, `CryptKeyFromPrivateKey`, `CryptKeyFromPublicKey`) |
| `Defuse\Crypto\Key` / `CryptTrait` | `oauth2server.EncryptionKey` (`GenerateDefuseKey`, `ParseDefuseKey`, `NewEncryptionKeyFromPassword`) |
| `Grant\AuthCodeGrant` | `oauth2server.AuthCodeGrant` (`NewAuthCodeGrant`) |
| `Grant\ClientCredentialsGrant` | `oauth2server.ClientCredentialsGrant` (`NewClientCredentialsGrant`) |
| `Grant\RefreshTokenGrant` | `oauth2server.RefreshTokenGrant` (`NewRefreshTokenGrant`) |
| `Grant\DeviceCodeGrant` | `oauth2server.DeviceCodeGrant` (`NewDeviceCodeGrant`) |
| `Grant\PasswordGrant` | `oauth2server.PasswordGrant` (`NewPasswordGrant`, legacy/discouraged) |
| `Grant\ImplicitGrant` | `oauth2server.ImplicitGrant` (`NewImplicitGrant`, legacy/discouraged) |
| `AuthorizationValidators\BearerTokenValidator` | `oauth2server.BearerTokenValidator` (`NewBearerTokenValidator`) |
| `RedirectUriValidators\RedirectUriValidator` | `oauth2server.ExactRedirectURIValidator` (`NewRedirectURIValidator`) |
| `CodeChallengeVerifiers\S256Verifier` / `PlainVerifier` | `oauth2server.S256Verifier` / `oauth2server.PlainVerifier` |
| `ResponseTypes\BearerTokenResponse` / `RedirectResponse` / `DeviceCodeResponse` | `oauth2server.BearerTokenResponse` / `RedirectResponse` / `DeviceCodeResponse` |
| `Exception\OAuthServerException` | `*oauth2server.ServerError` + sentinel errors (`ErrInvalidRequest`, `ErrInvalidClient`, etc.) |
| `Exception\UniqueTokenIdentifierConstraintViolationException` | `oauth2server.ErrUniqueTokenIdentifier` |
| `EventEmitting\EventEmitter`, `RequestEvent` | `oauth2server.EventEmitter`, `RequestEvent`, `RequestAccessTokenEvent`, `RequestRefreshTokenEvent` |
| `Middleware\AuthorizationServerMiddleware` | `oauth2server.AuthorizationServerMiddleware`, `laraveloauth2.TokenHandler` |
| `Middleware\ResourceServerMiddleware` | `oauth2server.ResourceServerMiddleware`, `laraveloauth2.ResourceServer` |
| `Repositories\*RepositoryInterface` | `oauth2server.*Repository` (all methods accept `context.Context`) |

## Before and after

PHP:

```php
$server = new AuthorizationServer(
    $clientRepo,
    $accessTokenRepo,
    $scopeRepo,
    new CryptKey('file:///path/to/private.key', $passphrase),
    Key::loadFromAsciiSafeString($defuseKey)
);
$server->enableGrantType(
    new AuthCodeGrant($authCodeRepo, $refreshTokenRepo, new DateInterval('PT10M')),
    new DateInterval('PT1H')
);
```

Go:

```go
privKey, err := oauth2.NewCryptKey("file:///path/to/private.key", oauth2.WithPassphrase(passphrase))
encKey, err := oauth2.ParseDefuseKey(defuseKey)

server, err := oauth2.NewAuthorizationServer(clientRepo, accessTokenRepo, scopeRepo, privKey, encKey)
grant, err := oauth2.NewAuthCodeGrant(authCodeRepo, refreshTokenRepo, 10*time.Minute)
err = server.EnableGrantType(grant, time.Hour)
```

## Interoperability with PHP-issued tokens

`laravel-go-oauth2-server` implements the exact `defuse/php-encryption` v2.0 wire format (`0xDEF50200`, `AES-256-CTR`, `HMAC-SHA256`, `HKDF-SHA256`, and 100,000-iteration `PBKDF2-HMAC-SHA256` for password keys) and signs/verifies `RS256` JWT access tokens with identical claim names (`aud`, `jti`, `iat`, `nbf`, `exp`, `sub`, `scopes`). Existing PHP-issued refresh tokens, authorization codes, and JWT access tokens decrypt and verify cleanly during migration when using the same RSA and Defuse keys.

## Deliberate security differences from PHP

- **PKCE `S256` enforced by default:** PHP enables both `S256` and `plain` and defaults `code_challenge_method` to `plain` when omitted. Go accepts only `S256` by default; pass `WithAllowPlainCodeChallenge(true)` (or `OAUTH2_ALLOW_PLAIN_PKCE=true`) to accept `plain`.
- **Auth code replay revokes issued tokens:** Replaying a used authorization code returns `invalid_grant` and also revokes access and refresh tokens previously issued for that code. Implement `AuthCodeConsumer` and `TokenFamilyTracker` for multi-instance durability.
- **RFC 8628 `slow_down` interval backoff:** Polling a pending device code too soon returns `slow_down` and increases the required polling interval by 5 seconds per RFC 8628 Section 3.5 (PHP keeps a fixed interval).
- **Bounded token and code lifetimes:** Zero, negative, or oversized TTLs are rejected at configuration time (configurable via `WithMaxAccessTokenTTL`, `WithMaxRefreshTokenTTL`, `WithMaxAuthCodeTTL`, `WithMaxDeviceCodeTTL`).
- **Cryptographic hardening:** RSA keys below 2048 bits are rejected; JWT headers with `crit` or duplicate JSON keys are rejected; encrypted ciphertexts and JWTs enforce byte-size limits before decoding or PBKDF2 derivation.
- **No open redirects:** `ServerError.WriteHTTPResponse` and `RedirectResponse` refuse CR/LF, relative paths, and unsafe schemes (`javascript:`, `data:`, `vbscript:`, `blob:`, `file:`).
- Private key files require restrictive Unix modes by default. Use 0600. To opt out explicitly use `WithKeyPermissionsCheck(false)`.

## Request and token boundaries

- Loopback redirects may vary only in the numeric port. Register a literal HTTP loopback address and preserve the path and query bytes.
- Device polling adds five seconds to the interval on each early poll, up to 300 seconds. A denied code is revoked.
- Authorization codes, approved device codes and rotating refresh tokens require an atomic claim in the repository.

A JWT expires at `exp` plus any configured leeway. Authorization codes, device codes and refresh tokens remain valid through their expiry second, matching the PHP grant checks. Use the same clock for issuance and validation.

Like league/oauth2-server 9.5.0, this package validates bearer tokens locally and checks revocation in the repository. It does not expose an RFC 7662 introspection endpoint.

The resource server requires the `Bearer` scheme and an `exp` claim by default. PHP also accepts a bare signed JWT and allows a missing `exp`. For legacy tokens without `exp`, use `WithResourceRequireExpiration(false)`.

## Device decisions and token history

Only the first decision on a pending, unexpired device code counts. Polls cannot overwrite consent. PHP 9.5.0 permits replacing decisions. The encrypted payload format stays the same. Import token history separately if replay must revoke descendants created by another issuer. A refresh token without history starts a family on first rotation. See [storage requirements](security.md).
