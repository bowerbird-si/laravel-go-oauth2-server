# Resource server

Validate OAuth 2.0 JWT bearer tokens, check revocation, pin asymmetric algorithms, and enforce scopes in `net/http` handlers and Laravel for Go routes.

## How validation works

`ResourceServer` delegates incoming `Authorization: Bearer <jwt>` requests to `BearerTokenValidator` (or a custom `AuthorizationValidator`):

1. Extracts the Bearer token (matching the `Bearer` scheme case-insensitively and rejecting empty or non-Bearer headers).
2. Checks compact JWT structure, strict unpadded base64url encoding, maximum byte length (`DefaultMaxTokenBytes = 16 KiB`), and rejects duplicate JSON keys and `crit` headers.
3. Verifies that the protected `alg` header matches the pinned asymmetric algorithm (`RS256` by default for RSA keys; `ES256`/`ES384`/`ES512` for matching ECDSA curves). `alg: "none"` and symmetric `HS*` algorithms are always rejected.
4. Validates `exp`, `nbf`, and `iat` against the server clock plus any configured leeway (`WithResourceLeeway`).
5. Queries `AccessTokenRepository.IsAccessTokenRevoked(ctx, jti)`.
6. Attaches an `*AuthenticatedToken` to the request context with `AccessTokenID`, `ClientID`, `UserID`, `Scopes`, and full `Claims`.

## Using ResourceServer with `net/http`

```go
rs, err := oauth2.NewResourceServer(
	accessTokenRepo,
	publicKey,
	oauth2.WithResourceLeeway(5*time.Second),
	oauth2.WithResourceRequireExpiration(true),
)
if err != nil {
	return err
}

apiHandler := oauth2.ResourceServerMiddleware(rs)(
	oauth2.RequireScopesMiddleware("read")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := oauth2.TokenFromContext(r.Context())
		_, _ = fmt.Fprintf(w, "user=%s client=%s", tok.UserID, tok.ClientID)
	})),
)
```

## Using ResourceServer with Laravel for Go

In `laraveloauth2`, `ResourceServer{}` reads the application's registered `*oauth2.ResourceServer`, attaches the verified token to the request context, and returns standard OAuth 2.0 JSON error responses (`401 access_denied`) on failure:

```go
r.Get("/api/orders", listOrders).Middleware(
	laraveloauth2.ResourceServer{},
	laraveloauth2.RequireScopes{Scopes: []string{"orders:read"}},
)

r.Post("/api/orders", createOrder).Middleware(
	laraveloauth2.ResourceServer{},
	laraveloauth2.RequireAnyScope{Scopes: []string{"orders:write", "admin"}},
)
```

Inside a handler, retrieve the token with `laraveloauth2.TokenFrom(req)`:

```go
func listOrders(req *web.Request) *web.Response {
	tok, ok := laraveloauth2.TokenFrom(req)
	if !ok {
		return web.Abort(http.StatusUnauthorized)
	}
	return web.JSON(map[string]any{
		"token_id": tok.AccessTokenID,
		"client":   tok.ClientID,
		"subject":  tok.UserID,
		"scopes":   tok.Scopes,
	})
}
```

## Error handling

All resource server rejections return `*oauth2.ServerError` matching `errors.Is(err, oauth2.ErrAccessDenied)` (HTTP 401, error type `access_denied`), except repository failures which return `ErrServerError` (HTTP 500).
