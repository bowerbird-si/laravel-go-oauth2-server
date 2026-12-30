# Getting started

Install `laravel-go-oauth2-server`, issue your first OAuth 2.0 bearer access token with the framework-free Go core, and wire the Laravel for Go v0.7.0 adapter.

See the [runnable Laravel example](cookbook.md#run-the-laravel-07-example) for a complete in-memory request cycle.

## Prerequisites

- Go 1.27 or newer
- For issuing tokens, an RSA (2048-bit minimum) or ECDSA (P-256, P-384, or P-521) signing key pair
- For issuing tokens, a 32-byte Defuse encryption key (`GenerateDefuseKey`) or encryption password for authorization codes and refresh tokens

## Verify tokens issued by another service

Register the package with the issuer's public PEM or key file path and an access token repository that checks revocation against the issuer's store.

```go
pkg := laraveloauth2.New(func(cfg *laraveloauth2.Config) {
    cfg.PublicKey = publicKey
    cfg.AccessTokens = accessTokens
})
```

Pass `pkg` to the Laravel package list and use the resource middleware on protected routes. Leave all grants disabled, including in the environment. This setup needs no private key, encryption key, client repository or scope repository.

## Installation

```shellscript
go get github.com/bowerbird-si/laravel-go-oauth2-server
```

## Minimal framework-free example

The root `oauth2server` package uses only the Go standard library and has no ORM or framework coupling. You supply repository implementations (or use `MemoryStore` for tests and prototypes):

```go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func main() {
	rawKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	privKey, _ := oauth2.CryptKeyFromPrivateKey(rawKey)
	pubKey, _ := privKey.PublicKey()
	encKey, _ := oauth2.GenerateDefuseKey()

	store := oauth2.NewMemoryStore()
	store.AddScope("read")
	store.AddClient(&oauth2.ClientEntity{
		ID:           "demo-client",
		ClientName:   "Demo Client",
		Confidential: true,
	}, "demo-secret")

	authServer, _ := oauth2.NewAuthorizationServer(store, store, store, privKey, encKey)
	_ = authServer.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)

	form := url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"read"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("demo-client", "demo-secret")

	rec := httptest.NewRecorder()
	_ = authServer.RespondToAccessTokenRequest(req, rec)

	var body struct {
		TokenType   string `json:"token_type"`
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)

	resourceServer, _ := oauth2.NewResourceServer(store, pubKey)
	apiReq := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	apiReq.Header.Set("Authorization", "Bearer "+body.AccessToken)
	_, token, _ := resourceServer.ValidateAuthenticatedRequest(apiReq)

	fmt.Println(body.TokenType, token.ClientID, token.Scopes)
}
```

## Laravel for Go v0.7.0 setup

Register `laraveloauth2.New(...)` in `laravel.Options.Packages`. Keys and TTLs load from `OAUTH2_*` environment variables first, then your configure callback runs:

```go
package main

import (
	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"github.com/bowerbird-si/laravel-go-oauth2-server/laraveloauth2"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func appOptions(store *oauth2.MemoryStore) laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laraveloauth2.New(func(cfg *laraveloauth2.Config) {
				cfg.Clients = store
				cfg.Scopes = store
				cfg.AccessTokens = store
				cfg.RefreshTokens = store
				cfg.AuthCodes = store
				cfg.EnableAuthCode = true
				cfg.EnableClientCredentials = true
				cfg.EnableRefreshToken = true
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/oauth/token", laraveloauth2.TokenHandler)
				r.Get("/api/me", func(req *web.Request) *web.Response {
					tok, _ := laraveloauth2.TokenFrom(req)
					return web.JSON(map[string]any{"sub": tok.UserID, "scopes": tok.Scopes})
				}).Middleware(
					laraveloauth2.ResourceServer{},
					laraveloauth2.RequireScopes{Scopes: []string{"read"}},
				)
			},
		},
	}
}
```

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `OAUTH2_PRIVATE_KEY` | empty | Inline PEM, filesystem path, or `file://` URI |
| `OAUTH2_PRIVATE_KEY_PASSPHRASE` | empty | Passphrase for PKCS#8 PBES2 or encrypted PEM private key |
| `OAUTH2_PUBLIC_KEY` | derived from private key | Verification key for `ResourceServer` |
| `OAUTH2_ENCRYPTION_KEY` | empty | Defuse ASCII-safe hex key (`def00000...`) |
| `OAUTH2_ENCRYPTION_PASSWORD` | empty | Password fallback for Defuse v2.0 PBKDF2 mode |
| `OAUTH2_DEFAULT_SCOPE` | empty | Space-delimited default scope when omitted |
| `OAUTH2_ACCESS_TOKEN_TTL` | `1h` | Go duration or integer seconds |
| `OAUTH2_REFRESH_TOKEN_TTL` | `720h` | Go duration or integer seconds |
| `OAUTH2_AUTH_CODE_TTL` | `10m` | Go duration or integer seconds |
| `OAUTH2_DEVICE_CODE_TTL` | `10m` | Go duration or integer seconds |
| `OAUTH2_REVOKE_REFRESH_TOKENS` | `true` | Revoke rotated refresh tokens |
| `OAUTH2_ALLOW_PLAIN_PKCE` | `false` | Opt in to RFC 7636 `plain` PKCE (`S256` enforced by default) |
| `OAUTH2_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS` | `true` | Require PKCE on public clients |
| `OAUTH2_LEEWAY` | `0s` | Clock skew leeway for JWT validation |
| `OAUTH2_REQUIRE_EXPIRATION` | `true` | Require `exp` claim on incoming bearer JWTs |
| `OAUTH2_JWT_ALGORITHM` | key default (`RS256` / `ES256`) | Pinned asymmetric JWS algorithm |
| `OAUTH2_JWT_KEY_ID` | empty | Optional protected `kid` header |
| `OAUTH2_DEVICE_VERIFICATION_URI` | empty | Verification URL for RFC 8628 device flow |
| `OAUTH2_DEVICE_RETRY_INTERVAL` | `5` | Minimum device polling interval in seconds |

## Next

- Configure all OAuth 2.0 grants in [Grants and flows](grants.md).
- Protect API endpoints in [Resource server](resource-server.md).
- Review end-to-end recipes in [Cookbook](cookbook.md).

## Distinguish machine and user access

Client credentials put the client ID in the subject, as in PHP. `AuthenticatedToken.IsClientToken()` checks whether those IDs match. Keep client and user IDs in separate namespaces. If they can overlap, equality cannot establish the grant type. Check trusted issuance records before authorizing a user action.

Prefer a generated Defuse key. Password mode runs 100,000 PBKDF2 rounds even for a correctly shaped input with an invalid tag. Rate-limit token requests before decryption and cap concurrent requests.

Send form-encoded token requests. JSON receives `invalid_request`. Use `DefaultConfig()` and private key mode 0600. Boot requires a verification key and access repository. Enabling grants also requires signing and encryption keys and the corresponding repositories.
