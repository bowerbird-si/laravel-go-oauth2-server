# Grants and flows

Configure Authorization Code with PKCE, Client Credentials, Refresh Token rotation, Device Authorization (RFC 8628), and legacy Password and Implicit grants.

## Authorization Code + PKCE (RFC 6749, RFC 7636)

Use `NewAuthCodeGrant` for browser apps, SPAs, and mobile or desktop clients.

- Public clients must supply a `code_challenge` by default.
- Only `S256` is accepted by default. Pass `WithAllowPlainCodeChallenge(true)` only if you must accept legacy `plain` challenges.
- Redirect URIs use exact string matching. Loopback URIs (`http://127.0.0.1[:port]/...` and `http://[::1][:port]/...`) follow RFC 8252 Section 7.3 and allow port variation only.
- Authorization codes are single-use. Replaying a used code returns `invalid_grant` (`ErrInvalidGrant`) and revokes access and refresh tokens previously issued for that code. Implement `AuthCodeConsumer` and `TokenFamilyTracker` on the code and refresh repositories respectively for durable multi-replica protection.

```go
grant, err := oauth2.NewAuthCodeGrant(authCodeRepo, refreshTokenRepo, 10*time.Minute)
if err != nil {
	return err
}
if err := authServer.EnableGrantType(grant, time.Hour); err != nil {
	return err
}
```

## Client Credentials (RFC 6749 Section 4.4)

Use `NewClientCredentialsGrant` for machine-to-machine services. Only confidential clients (`Client.IsConfidential() == true`) are permitted; public clients fail with `invalid_client` (`ErrInvalidClient`) and emit `client.authentication.failed`. No refresh token is issued, and the JWT `sub` claim defaults to `client_id`.

```go
if err := authServer.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour); err != nil {
	return err
}
```

## Refresh Token rotation (RFC 6749 Section 6)

Use `NewRefreshTokenGrant` to exchange an encrypted refresh token for a fresh access token and rotated refresh token.

- Rotation is enabled by default (`RevokeRefreshTokens = true`): the previous refresh token is claimed and its access token revoked before minting replacements.
- Replaying a revoked refresh token fails with `ErrInvalidRefreshToken` and revokes the associated access token ID.
- Scope requests during refresh may narrow the original scopes, never add new ones; adding a scope returns `ErrInvalidScope`.

```go
rtGrant, err := oauth2.NewRefreshTokenGrant(refreshTokenRepo)
if err != nil {
	return err
}
if err := authServer.EnableGrantType(rtGrant, time.Hour); err != nil {
	return err
}
```

## Device Authorization (RFC 8628)

Use `NewDeviceCodeGrant` for input-constrained devices such as CLIs and TVs.

- `RespondToDeviceAuthorizationRequest` issues a 40-byte hex `device_code`, an 8-character consonant `user_code` (`BCDFGHJKLMNPQRSTVWXZ`), and `verification_uri`. Enable `WithIntervalVisibility(true)` and `WithIncludeVerificationURIComplete(true)` when clients expect `interval` or `verification_uri_complete`.
- `CompleteDeviceAuthorizationRequest` records user approval or denial after the user signs in at the verification URI.
- Polling `RespondToAccessTokenRequest` returns `ErrAuthorizationPending` while awaiting consent, `ErrSlowDown` (increasing the polling interval by 5 seconds per RFC 8628 Section 3.5) when polled too soon, `ErrExpiredToken` after expiry, and `ErrAccessDenied` when denied. Once approved, the device code is revoked and tokens are issued.

```go
dcGrant, err := oauth2.NewDeviceCodeGrant(
	deviceCodeRepo,
	refreshTokenRepo,
	10*time.Minute,
	"https://auth.example.test/device",
	oauth2.WithDeviceRetryInterval(5),
	oauth2.WithIntervalVisibility(true),
	oauth2.WithIncludeVerificationURIComplete(true),
)
if err != nil {
	return err
}
if err := authServer.EnableGrantType(dcGrant, time.Hour); err != nil {
	return err
}
```

## Legacy grants (discouraged)

`PasswordGrant` and `ImplicitGrant` are ported for backwards compatibility with `league/oauth2-server` 9.5.0, but both are discouraged by RFC 9700 (OAuth 2.0 Security Best Current Practice) and removed in OAuth 2.1:

- **Password grant (`NewPasswordGrant`)** exposes user passwords directly to client software and bypasses MFA or delegated consent flows.
- **Implicit grant (`NewImplicitGrant`)** returns raw bearer tokens in redirect fragments, exposing them to browser history, referrer headers, and client-side scripts.

Neither grant is enabled by default. Prefer `AuthCodeGrant` with PKCE `S256` for all user-facing flows.
