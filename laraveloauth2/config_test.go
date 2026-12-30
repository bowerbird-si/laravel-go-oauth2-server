package laraveloauth2_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"github.com/bowerbird-si/laravel-go-oauth2-server/laraveloauth2"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestLaravelAdapterConfigValidationAndRedaction(t *testing.T) {
	t.Parallel()
	privPEM, pubPEM, defuseKey := generatePEMPair(t)

	cfg := laraveloauth2.DefaultConfig()
	cfg.PrivateKey = privPEM
	cfg.PrivateKeyPassphrase = "super-secret-passphrase"
	cfg.EncryptionKey = defuseKey
	cfg.EncryptionPassword = "super-secret-password"

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("oauth2 config", "cfg", cfg)
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	logged := buf.String() + fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg) + string(encoded)
	for _, secret := range []string{"BEGIN PRIVATE KEY", "super-secret-passphrase", defuseKey, "super-secret-password"} {
		if strings.Contains(logged, secret) {
			t.Fatal("expected redacted config")
		}
	}

	// Invalid TTL rejected.
	bad := laraveloauth2.DefaultConfig()
	bad.AccessTokenTTL = 0
	if err := bad.Validate(); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for zero TTL, got %v", err)
	}

	// EnableDeviceCode without DeviceVerificationURI rejected.
	badDev := laraveloauth2.DefaultConfig()
	badDev.EnableDeviceCode = true
	if err := badDev.Validate(); err == nil {
		t.Fatal("expected error when DeviceVerificationURI missing")
	}

	// Relative key paths resolved against App.BasePath.
	dir := t.TempDir()
	privPath := filepath.Join(dir, "priv.pem")
	pubPath := filepath.Join(dir, "pub.pem")
	_ = os.WriteFile(privPath, []byte(privPEM), 0o600)
	_ = os.WriteFile(pubPath, []byte(pubPEM), 0o600)

	store := oauth2.NewMemoryStore()
	store.AddScope("read")
	store.AddScope("write")
	store.AddClient(&oauth2.ClientEntity{ID: "c1", Confidential: true, Redirects: []string{"https://app.example.test/cb"}}, "s1")
	store.AddUser("alice", "pw1", "u1")

	appCfg := laraveltest.Config()
	appCfg.App.BasePath = dir
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"OAUTH2_PRIVATE_KEY":        "priv.pem",
			"OAUTH2_PUBLIC_KEY":         "file://pub.pem",
			"OAUTH2_ENCRYPTION_KEY":     defuseKey,
			"OAUTH2_ACCESS_TOKEN_TTL":   "900",
			"OAUTH2_ALLOW_PLAIN_PKCE":   "false",
			"OAUTH2_REQUIRE_EXPIRATION": "true",
		}),
		Config: appCfg,
		Packages: []laravel.Package{
			laraveloauth2.New(func(c *laraveloauth2.Config) {
				c.Clients = store
				c.Scopes = store
				c.AccessTokens = store
				c.RefreshTokens = store
				c.Users = store
				c.EnableClientCredentials = true
				c.EnableRefreshToken = true
				c.EnablePassword = true
				c.EnableImplicit = true
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/oauth/token", laraveloauth2.TokenHandler)
				r.Get("/api/any", func(req *web.Request) *web.Response {
					c := laraveloauth2.ConfigFrom(req)
					return web.JSON(map[string]any{"ttl": c.AccessTokenTTL.Seconds()})
				}).Middleware(
					laraveloauth2.ResourceServer{},
					laraveloauth2.RequireAnyScope{Scopes: []string{"write", "read"}},
				)
			},
		},
	})
	if err != nil {
		t.Fatalf("boot app with relative keys: %v", err)
	}
	defer func() { _ = app.Close() }()

	if laraveloauth2.AuthorizationServerFrom(app.Context(context.Background())) == nil {
		t.Fatal("expected AuthorizationServer registered")
	}
	if laraveloauth2.ResourceServerFrom(app.Context(context.Background())) == nil {
		t.Fatal("expected ResourceServer registered")
	}

	// Password grant + RequireAnyScope test.
	form := url.Values{
		"grant_type": {"password"},
		"username":   {"alice"},
		"password":   {"pw1"},
		"scope":      {"read"},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("c1", "s1")
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password grant failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)
	if tokResp.ExpiresIn != 900 {
		t.Fatalf("expected expires_in=900 from env seconds, got %d", tokResp.ExpiresIn)
	}

	apiRec := httptest.NewRecorder()
	apiReq := httptest.NewRequest(http.MethodGet, "/api/any", nil)
	apiReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	app.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("RequireAnyScope failed: %d %s", apiRec.Code, apiRec.Body.String())
	}
}
