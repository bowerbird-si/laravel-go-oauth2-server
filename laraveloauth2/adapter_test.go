package laraveloauth2_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"github.com/bowerbird-si/laravel-go-oauth2-server/laraveloauth2"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func generatePEMPair(t testing.TB) (privPEM, pubPEM, defuseKey string) {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	privDER, _ := x509.MarshalPKCS8PrivateKey(raw)
	pubDER, _ := x509.MarshalPKIXPublicKey(&raw.PublicKey)
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	ek, err := oauth2.GenerateDefuseKey()
	if err != nil {
		t.Fatalf("generate defuse key: %v", err)
	}
	defuseKey, err = ek.SaveToASCIISafeString()
	if err != nil {
		t.Fatalf("save defuse key: %v", err)
	}
	return privPEM, pubPEM, defuseKey
}

func TestLaravelAdapterEndToEnd(t *testing.T) {
	privPEM, pubPEM, defuseKey := generatePEMPair(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	store := oauth2.NewMemoryStore()
	store.AddScope("read")
	store.AddScope("write")
	store.AddClient(&oauth2.ClientEntity{
		ID:           "web-app",
		ClientName:   "Web App",
		Redirects:    []string{"https://app.example.test/callback"},
		Confidential: true,
	}, "client-secret-value")
	store.AddClient(&oauth2.ClientEntity{
		ID:           "spa-app",
		ClientName:   "SPA",
		Redirects:    []string{"https://spa.example.test/callback"},
		Confidential: false,
	}, "")

	env := config.NewEnv(map[string]string{
		"OAUTH2_PRIVATE_KEY":           privPEM,
		"OAUTH2_PUBLIC_KEY":            pubPEM,
		"OAUTH2_ENCRYPTION_KEY":        defuseKey,
		"OAUTH2_DEFAULT_SCOPE":         "read",
		"OAUTH2_ACCESS_TOKEN_TTL":      "30m",
		"OAUTH2_DEVICE_RETRY_INTERVAL": "5",
	})

	pkg := laraveloauth2.New(func(cfg *laraveloauth2.Config) {
		cfg.Clients = store
		cfg.Scopes = store
		cfg.AccessTokens = store
		cfg.RefreshTokens = store
		cfg.AuthCodes = store
		cfg.DeviceCodes = store
		cfg.Clock = func() time.Time { return now }
		cfg.EnableAuthCode = true
		cfg.EnableClientCredentials = true
		cfg.EnableRefreshToken = true
		cfg.EnableDeviceCode = true
		cfg.DeviceVerificationURI = "https://auth.example.test/device"
	})

	app, err := laravel.New(laravel.Options{
		Env:      env,
		Config:   laraveltest.Config(),
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Get("/oauth/authorize", func(req *web.Request) *web.Response {
					srv := laraveloauth2.AuthorizationServerFrom(req)
					authReq, err := srv.ValidateAuthorizationRequest(req.Request)
					if err != nil {
						return laraveloauth2.WriteServerError(err)
					}
					authReq.User = oauth2.UserEntity{ID: "user-99"}
					authReq.AuthorizationApproved = true
					return laraveloauth2.CompleteAuthorization(req, authReq)
				})
				r.Post("/oauth/token", laraveloauth2.TokenHandler)
				r.Post("/oauth/device", laraveloauth2.DeviceAuthorizationHandler)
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
				r.Get("/api/admin", func(_ *web.Request) *web.Response {
					return web.Text("ok")
				}).Middleware(
					laraveloauth2.ResourceServer{},
					laraveloauth2.RequireScopes{Scopes: []string{"write"}},
				)
			},
		},
	})
	if err != nil {
		t.Fatalf("boot laravel app: %v", err)
	}
	defer func() { _ = app.Close() }()

	// 1. Authorization Code + PKCE S256 flow via Laravel routes.
	verifier := strings.Repeat("k", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authRec := httptest.NewRecorder()
	authReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=spa-app&state=s1&code_challenge="+challenge+"&code_challenge_method=S256", nil)
	app.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from /oauth/authorize, got %d: %s", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"spa-app"},
		"code":          {code},
		"code_verifier": {verifier},
	}
	tokRec := httptest.NewRecorder()
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	app.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/token, got %d: %s", tokRec.Code, tokRec.Body.String())
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokBody)
	if tokBody.ExpiresIn != 1800 || tokBody.AccessToken == "" {
		t.Fatalf("unexpected token response: %+v", tokBody)
	}

	// 2. Protected route with ResourceServer + RequireScopes passes for "read".
	apiRec := httptest.NewRecorder()
	apiReq := httptest.NewRequest(http.MethodGet, "/api/profile", nil)
	apiReq.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	app.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/profile, got %d: %s", apiRec.Code, apiRec.Body.String())
	}

	// 3. Protected route requiring "write" returns 401 access_denied.
	adminRec := httptest.NewRecorder()
	adminReq := httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	adminReq.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	app.ServeHTTP(adminRec, adminReq)
	if adminRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from /api/admin, got %d", adminRec.Code)
	}

	// 4. Device authorization route returns RFC 8628 JSON.
	devForm := url.Values{"client_id": {"spa-app"}}
	devRec := httptest.NewRecorder()
	devReq := httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader(devForm.Encode()))
	devReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	app.ServeHTTP(devRec, devReq)
	if devRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/device, got %d: %s", devRec.Code, devRec.Body.String())
	}
}
