# Cookbook

## Run the Laravel 0.7 example

The [complete application test](../laraveloauth2/adapter_test.go) registers the provider, issues a token and calls a protected route in memory. It uses synthetic clients and generated test keys. Run it from the repository root.

```sh
go test ./laraveloauth2 -run TestLaravelAdapterEndToEnd
```

Use a shared store across workers. Claim the code or rotating refresh token in a single conditional write before issuing tokens. For example, update a row only where its identifier matches and its consumption timestamp is null. Check the affected row count. Return `alreadyConsumed=false` for exactly one updated row from `ConsumeAuthCode`, `ConsumeDeviceCode` and `ConsumeRefreshToken`. Propagate storage errors. Revoking the old access token is a separate operation.


Complete, tested recipes for Authorization Code + PKCE, machine-to-machine APIs, refresh token rotation, device authorization, and custom token responses.

## Recipe 1: Authorization Code + PKCE S256 in Laravel for Go

**Goal:** Authorize a public SPA or mobile client with PKCE S256 and protect an API route with scopes.

**Setup:** Register `laraveloauth2.New` with `EnableAuthCode = true` and `EnableRefreshToken = true`, and mount `/oauth/authorize`, `/oauth/token`, and your protected API route.

```go
r.Get("/oauth/authorize", func(req *web.Request) *web.Response {
	srv := laraveloauth2.AuthorizationServerFrom(req)
	authReq, err := srv.ValidateAuthorizationRequest(req.Request)
	if err != nil {
		return laraveloauth2.WriteServerError(err)
	}
	// In production, authenticate the user session and render a CSRF-protected consent page.
	authReq.User = oauth2.UserEntity{ID: "user-99"}
	authReq.AuthorizationApproved = true
	return laraveloauth2.CompleteAuthorization(req, authReq)
})

r.Post("/oauth/token", laraveloauth2.TokenHandler)

r.Get("/api/profile", func(req *web.Request) *web.Response {
	tok, _ := laraveloauth2.TokenFrom(req)
	return web.JSON(map[string]any{
		"user":   tok.UserID,
		"client": tok.ClientID,
		"scopes": tok.Scopes,
	})
}).Middleware(
	laraveloauth2.ResourceServer{},
	laraveloauth2.RequireScopes{Scopes: []string{"read"}},
)
```

**How it works and pitfalls:** `ValidateAuthorizationRequest` checks `client_id`, `redirect_uri`, `scope`, and PKCE `S256` before your consent handler runs. If the user denies access (`AuthorizationApproved = false`), `CompleteAuthorization` redirects back with `error=access_denied` and preserves `state`. Never redirect errors before `ValidateAuthorizationRequest` succeeds.

## Recipe 2: Refresh token rotation with scope narrowing

**Goal:** Issue short-lived access tokens and rotate refresh tokens while allowing clients to request a smaller scope set on refresh.

```go
rtGrant, _ := oauth2.NewRefreshTokenGrant(store)
_ = rtGrant.SetRefreshTokenTTL(14 * 24 * time.Hour)
_ = authServer.EnableGrantType(rtGrant, 15*time.Minute)

// Client sends grant_type=refresh_token&refresh_token=...&scope=read
// Rotation claims the refresh token before revoking the access token.
```

**How it works and pitfalls:** Requesting a scope not present in the original refresh token returns `ErrInvalidScope` (HTTP 400). Replaying a revoked refresh token fails with `ErrInvalidRefreshToken` and also revokes the access token linked to that refresh token.

## Recipe 3: RFC 8628 Device Authorization for CLIs

**Goal:** Let a CLI obtain tokens without an embedded browser while enforcing polling rate limits.

```go
dcGrant, _ := oauth2.NewDeviceCodeGrant(
	store,
	store,
	10*time.Minute,
	"https://auth.example.test/device",
	oauth2.WithDeviceRetryInterval(5),
	oauth2.WithIntervalVisibility(true),
	oauth2.WithIncludeVerificationURIComplete(true),
)
_ = authServer.EnableGrantType(dcGrant, time.Hour)

// 1. CLI POSTs /oauth/device with client_id and scope -> receives device_code + user_code.
// 2. User signs in at verification_uri and approves:
_ = authServer.CompleteDeviceAuthorizationRequest(ctx, deviceCode, "user-42", true)
// 3. CLI polls /oauth/token with grant_type=urn:ietf:params:oauth:grant-type:device_code.
```

**How it works and pitfalls:** Polling faster than `interval` returns `ErrSlowDown` and increases the required polling interval by 5 seconds per RFC 8628 Section 3.5. Denied codes are revoked immediately and return `ErrAccessDenied`.

## Recipe 4: Custom token response fields and audit events

**Goal:** Attach custom non-standard fields to token responses and record authentication failures and token issuance events.

```go
rt := oauth2.NewBearerTokenResponse()
rt.ExtraParams = func(token oauth2.AccessToken) map[string]any {
	return map[string]any{
		"scope": strings.Join(scopeIDs(token.Scopes()), " "),
	}
}

emitter := oauth2.NewEventEmitter()
emitter.AddListener(oauth2.EventClientAuthenticationFailed, func(ev oauth2.Event) {
	slog.Warn("oauth2 client auth failed", "path", ev.Request().URL.Path)
}, oauth2.ListenerPriorityHigh)

emitter.AddListener(oauth2.EventAccessTokenIssued, func(ev oauth2.Event) {
	if tokEv, ok := ev.(*oauth2.RequestAccessTokenEvent); ok {
		slog.Info("oauth2 access token issued", "jti", tokEv.AccessToken().Identifier())
	}
})

authServer, err := oauth2.NewAuthorizationServer(
	store, store, store, privKey, encKey,
	oauth2.WithResponseType(rt),
	oauth2.WithEmitter(emitter),
)
```

**How it works and pitfalls:** Standard OAuth fields (`token_type`, `expires_in`, `access_token`, `refresh_token`) always take precedence over `ExtraParams`, so custom hooks cannot accidentally corrupt the token response contract. Never log raw tokens, keys, or client secrets in listeners.

## Shared storage

Use the same durable refresh repository for authorization codes and rotation across workers. Keep consumed code IDs and their token history while any descendant can still be used. Replays close the family even after code expiry.

- Serialize `RecordTokens` and `CloseFamily` on the same family. Record the access ID, optional refresh ID and reverse lookup from refresh ID to family in one transaction. Closing marks even an empty family closed and returns all recorded pairs for revocation. Reject late inserts so the issuer can revoke the new pair. Propagate storage errors.
- Reuse of a revoked, unexpired refresh token emits `refresh_token.reused` with token, user and client IDs. Set `RevokeFamilyOnReuse` on the refresh grant before registration to revoke descendants too. Log only the identifiers.
- `DecideDeviceCode` must atomically set user and decision only for a pending, unrevoked code through its expiry second. Return whether the write succeeded. `PollDeviceCode` updates only the pending code's poll time and interval atomically and reports an early poll. Never save a stale device snapshot.
