package oauth2server_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func setupTestServer(t *testing.T, nowPtr *time.Time) (*oauth2.AuthorizationServer, *oauth2.ResourceServer, *oauth2.MemoryStore) {
	t.Helper()
	_, _, priv, pub := generateTestRSAKeys(t)
	encKey, err := oauth2.GenerateDefuseKey()
	if err != nil {
		t.Fatalf("generate enc key: %v", err)
	}
	store := oauth2.NewMemoryStore()
	store.AddScope("read")
	store.AddScope("write")
	store.AddScope("admin")
	store.AddClient(&oauth2.ClientEntity{
		ID:           "conf-client",
		ClientName:   "Confidential App",
		Redirects:    []string{"https://app.example.test/callback", "http://127.0.0.1:8080/cb"},
		Confidential: true,
	}, "top-secret-value")
	store.AddClient(&oauth2.ClientEntity{
		ID:           "pub-client",
		ClientName:   "Public SPA",
		Redirects:    []string{"https://spa.example.test/callback"},
		Confidential: false,
	}, "")
	store.AddClient(&oauth2.ClientEntity{
		ID:            "cc-only",
		ClientName:    "Machine Client",
		Confidential:  true,
		AllowedGrants: []string{oauth2.GrantTypeClientCredentials},
	}, "machine-secret")
	store.AddUser("alice@example.test", "synthetic-password-1", "user-1")

	clock := func() time.Time { return *nowPtr }

	authServer, err := oauth2.NewAuthorizationServer(store, store, store, priv, encKey, oauth2.WithClock(clock))
	if err != nil {
		t.Fatalf("new auth server: %v", err)
	}
	resServer, err := oauth2.NewResourceServer(store, pub, oauth2.WithResourceClock(clock))
	if err != nil {
		t.Fatalf("new resource server: %v", err)
	}
	return authServer, resServer, store
}

func pkceS256(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func postForm(target string, form url.Values, basicUser, basicPass string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	return req
}

func TestAuthCodeGrantPKCES256AndReplayRevocation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, resServer, store := setupTestServer(t, &now)

	acGrant, err := oauth2.NewAuthCodeGrant(store, store, 10*time.Minute)
	if err != nil {
		t.Fatalf("new auth code grant: %v", err)
	}
	if err := authServer.EnableGrantType(acGrant, time.Hour); err != nil {
		t.Fatalf("enable grant: %v", err)
	}

	// Public client without code_challenge must be rejected.
	reqNoPKCE := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=pub-client&scope=read", nil)
	if _, err := authServer.ValidateAuthorizationRequest(reqNoPKCE); !errors.Is(err, oauth2.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for public client without PKCE, got %v", err)
	}

	// Public client with plain PKCE rejected by default (S256 enforced).
	verifier := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
	reqPlain := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=pub-client&scope=read&code_challenge="+url.QueryEscape(verifier)+"&code_challenge_method=plain", nil)
	if _, err := authServer.ValidateAuthorizationRequest(reqPlain); !errors.Is(err, oauth2.ErrInvalidRequest) {
		t.Fatalf("expected plain PKCE rejected by default, got %v", err)
	}

	// Valid S256 PKCE authorization request.
	challenge := pkceS256(verifier)
	reqAuth := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=pub-client&redirect_uri="+url.QueryEscape("https://spa.example.test/callback")+"&scope=read+write&state=xyz123&code_challenge="+url.QueryEscape(challenge)+"&code_challenge_method=S256", nil)
	authReq, err := authServer.ValidateAuthorizationRequest(reqAuth)
	if err != nil {
		t.Fatalf("validate auth request: %v", err)
	}
	authReq.User = oauth2.UserEntity{ID: "user-1"}
	authReq.AuthorizationApproved = true

	rec := httptest.NewRecorder()
	if err := authServer.CompleteAuthorizationRequest(context.Background(), authReq, rec); err != nil {
		t.Fatalf("complete auth request: %v", err)
	}
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect location: %v", err)
	}
	if loc.Query().Get("state") != "xyz123" {
		t.Fatalf("missing state in redirect: %s", loc)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code")
	}

	// Wrong code_verifier fails with invalid_grant.
	badVerifierReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"redirect_uri":  {"https://spa.example.test/callback"},
		"code":          {code},
		"code_verifier": {strings.Repeat("a", 43)},
	}, "", "")
	if err := authServer.RespondToAccessTokenRequest(badVerifierReq, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant on wrong verifier, got %v", err)
	}

	// Valid exchange succeeds.
	tokRec := httptest.NewRecorder()
	tokReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"redirect_uri":  {"https://spa.example.test/callback"},
		"code":          {code},
		"code_verifier": {verifier},
	}, "", "")
	if err := authServer.RespondToAccessTokenRequest(tokReq, tokRec); err != nil {
		t.Fatalf("exchange auth code: %v", err)
	}
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", tokRec.Code)
	}
	var tokenResp struct {
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("unmarshal token response: %v", err)
	}
	if tokenResp.TokenType != "Bearer" || tokenResp.ExpiresIn != 3600 || tokenResp.AccessToken == "" || tokenResp.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", tokenResp)
	}

	// Access token validates on ResourceServer before replay.
	apiReq := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	apiReq.Header.Set("Authorization", tokenResp.AccessToken)
	if _, _, err := resServer.ValidateAuthenticatedRequest(apiReq); err == nil {
		t.Fatal("expected Bearer scheme requirement")
	}
	apiReq.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	_, authed, err := resServer.ValidateAuthenticatedRequest(apiReq)
	if err != nil {
		t.Fatalf("validate access token: %v", err)
	}
	if authed.UserID != "user-1" || authed.ClientID != "pub-client" || !authed.HasAllScopes("read", "write") {
		t.Fatalf("unexpected authed token: %+v", authed)
	}

	rt, _ := oauth2.NewRefreshTokenGrant(store)
	if err := authServer.EnableGrantType(rt, time.Hour); err != nil {
		t.Fatal(err)
	}
	rotated := httptest.NewRecorder()
	if err := authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"pub-client"}, "refresh_token": {tokenResp.RefreshToken}}, "", ""), rotated); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &tokenResp); err != nil {
		t.Fatal(err)
	}
	apiReq.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	if _, _, err := resServer.ValidateAuthenticatedRequest(apiReq); err != nil {
		t.Fatal(err)
	}
	now = now.Add(11 * time.Minute)
	// Replaying the same authorization code MUST fail AND revoke the previously issued access & refresh tokens!
	replayReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"redirect_uri":  {"https://spa.example.test/callback"},
		"code":          {code},
		"code_verifier": {verifier},
	}, "", "")
	if err := authServer.RespondToAccessTokenRequest(replayReq, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant on auth code replay, got %v", err)
	}

	// The previously issued access token must now be revoked!
	if _, _, err := resServer.ValidateAuthenticatedRequest(apiReq); !errors.Is(err, oauth2.ErrAccessDenied) {
		t.Fatalf("expected previously issued access token to be revoked after auth code replay, got %v", err)
	}
}

func TestAuthCodeConcurrentRedemptionSingleUse(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, _, store := setupTestServer(t, &now)

	acGrant, _ := oauth2.NewAuthCodeGrant(store, store, 10*time.Minute)
	_ = authServer.EnableGrantType(acGrant, time.Hour)

	verifier := strings.Repeat("v", 50)
	reqAuth := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=pub-client&code_challenge="+pkceS256(verifier)+"&code_challenge_method=S256", nil)
	authReq, err := authServer.ValidateAuthorizationRequest(reqAuth)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	authReq.User = oauth2.UserEntity{ID: "user-1"}
	authReq.AuthorizationApproved = true
	rec := httptest.NewRecorder()
	if err := authServer.CompleteAuthorizationRequest(context.Background(), authReq, rec); err != nil {
		t.Fatalf("complete: %v", err)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	code := loc.Query().Get("code")

	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := postForm("/oauth/token", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {"pub-client"},
				"code":          {code},
				"code_verifier": {verifier},
			}, "", "")
			if err := authServer.RespondToAccessTokenRequest(req, httptest.NewRecorder()); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes > 1 {
		t.Fatalf("expected at most 1 concurrent redemption to succeed, got %d", successes)
	}
}

func TestClientCredentialsAndRefreshTokenRotation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, resServer, store := setupTestServer(t, &now)

	var events []string
	authServer.Emitter().AddListener(oauth2.EventAccessTokenIssued, func(e oauth2.Event) {
		events = append(events, e.Name())
	})
	authServer.Emitter().AddListener(oauth2.EventRefreshTokenIssued, func(e oauth2.Event) {
		events = append(events, e.Name())
	})

	_ = authServer.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)
	pwGrant, _ := oauth2.NewPasswordGrant(store, store)
	_ = authServer.EnableGrantType(pwGrant, time.Hour)
	rtGrant, _ := oauth2.NewRefreshTokenGrant(store)
	_ = authServer.EnableGrantType(rtGrant, time.Hour)

	// 1. Client credentials with Basic auth.
	ccRec := httptest.NewRecorder()
	ccReq := postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "cc-only", "machine-secret")
	if err := authServer.RespondToAccessTokenRequest(ccReq, ccRec); err != nil {
		t.Fatalf("client credentials failed: %v", err)
	}
	var ccBody map[string]any
	_ = json.Unmarshal(ccRec.Body.Bytes(), &ccBody)
	if ccBody["refresh_token"] != nil {
		t.Fatal("client_credentials must not issue refresh token")
	}

	// Public client rejected on client_credentials.
	pubCC := postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"pub-client"}}, "", "")
	if err := authServer.RespondToAccessTokenRequest(pubCC, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidClient) {
		t.Fatalf("expected ErrInvalidClient for public client on client_credentials, got %v", err)
	}

	// 2. Password grant issues access + refresh tokens.
	pwRec := httptest.NewRecorder()
	pwReq := postForm("/oauth/token", url.Values{
		"grant_type": {"password"},
		"username":   {"alice@example.test"},
		"password":   {"synthetic-password-1"},
		"scope":      {"read write"},
	}, "conf-client", "top-secret-value")
	if err := authServer.RespondToAccessTokenRequest(pwReq, pwRec); err != nil {
		t.Fatalf("password grant failed: %v", err)
	}
	var pwBody struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(pwRec.Body.Bytes(), &pwBody)

	// 3. Scope escalation during refresh must be rejected.
	escalateReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {pwBody.RefreshToken},
		"scope":         {"read admin"},
	}, "conf-client", "top-secret-value")
	if err := authServer.RespondToAccessTokenRequest(escalateReq, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope on scope escalation, got %v", err)
	}

	// 4. Valid refresh narrows scope and rotates both tokens.
	rtRec := httptest.NewRecorder()
	rtReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {pwBody.RefreshToken},
		"scope":         {"read"},
	}, "conf-client", "top-secret-value")
	if err := authServer.RespondToAccessTokenRequest(rtReq, rtRec); err != nil {
		t.Fatalf("refresh token grant failed: %v", err)
	}
	var rtBody struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rtRec.Body.Bytes(), &rtBody)

	// Old access token must be revoked.
	oldAPI := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	oldAPI.Header.Set("Authorization", "Bearer "+pwBody.AccessToken)
	if _, _, err := resServer.ValidateAuthenticatedRequest(oldAPI); !errors.Is(err, oauth2.ErrAccessDenied) {
		t.Fatalf("expected old access token revoked after refresh, got %v", err)
	}

	var reuse *oauth2.RefreshTokenReuseEvent
	authServer.Emitter().AddListener(oauth2.EventRefreshTokenReused, func(e oauth2.Event) { reuse = e.(*oauth2.RefreshTokenReuseEvent) })
	// Replaying old refresh token must fail.
	if err := authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {pwBody.RefreshToken},
		"scope":         {"not-granted"},
	}, "conf-client", "top-secret-value"), httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken on rotated refresh token replay, got %v", err)
	}

	if reuse == nil || reuse.ClientID != "conf-client" || reuse.UserID != "user-1" || reuse.TokenID == "" {
		t.Fatal("missing reuse identifiers")
	}
	// New access token works with narrowed scope only.
	newAPI := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	newAPI.Header.Set("Authorization", "Bearer "+rtBody.AccessToken)
	_, tok, err := resServer.ValidateAuthenticatedRequest(newAPI)
	if err != nil {
		t.Fatalf("validate rotated access token: %v", err)
	}
	if !tok.HasScope("read") || tok.HasScope("write") {
		t.Fatalf("expected only scope 'read', got %v", tok.Scopes)
	}
	rtGrant.RevokeFamilyOnReuse = true
	if err := authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {pwBody.RefreshToken},
		"scope":         {"not-granted"},
	}, "conf-client", "top-secret-value"), httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken on rotated refresh token replay, got %v", err)
	}

	if _, _, err := resServer.ValidateAuthenticatedRequest(newAPI); !errors.Is(err, oauth2.ErrAccessDenied) {
		t.Fatal("family remains active")
	}
	if len(events) < 3 {
		t.Fatalf("expected token lifecycle events, got %v", events)
	}
}

func TestDeviceCodeGrantFlowAndSlowDown(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, _, store := setupTestServer(t, &now)

	dcGrant, err := oauth2.NewDeviceCodeGrant(
		store, store, 10*time.Minute, "https://auth.example.test/device",
		oauth2.WithDeviceRetryInterval(5),
		oauth2.WithIntervalVisibility(true),
		oauth2.WithIncludeVerificationURIComplete(true),
	)
	if err != nil {
		t.Fatalf("new device code grant: %v", err)
	}
	_ = authServer.EnableGrantType(dcGrant, time.Hour)

	devRec := httptest.NewRecorder()
	devReq := postForm("/oauth/device", url.Values{"client_id": {"pub-client"}, "scope": {"read"}}, "", "")
	if err := authServer.RespondToDeviceAuthorizationRequest(devReq, devRec); err != nil {
		t.Fatalf("device auth request: %v", err)
	}
	var devBody struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int64  `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	_ = json.Unmarshal(devRec.Body.Bytes(), &devBody)
	if devBody.DeviceCode == "" || len(devBody.UserCode) != 8 || devBody.Interval != 5 {
		t.Fatalf("unexpected device response: %+v", devBody)
	}
	if devBody.VerificationURIComplete != "https://auth.example.test/device?user_code="+devBody.UserCode {
		t.Fatalf("unexpected verification_uri_complete: %q", devBody.VerificationURIComplete)
	}

	poll := func() error {
		return authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
			"grant_type":  {oauth2.GrantTypeDeviceCode},
			"client_id":   {"pub-client"},
			"device_code": {devBody.DeviceCode},
		}, "", ""), httptest.NewRecorder())
	}

	// First poll -> authorization_pending
	if err := poll(); !errors.Is(err, oauth2.ErrAuthorizationPending) {
		t.Fatalf("expected authorization_pending, got %v", err)
	}
	// Poll 2 seconds later -> slow_down!
	now = now.Add(2 * time.Second)
	if err := poll(); !errors.Is(err, oauth2.ErrSlowDown) {
		t.Fatalf("expected slow_down on early poll, got %v", err)
	}
	// Poll 6 seconds later -> still slow_down because interval increased by 5s to 10s!
	now = now.Add(6 * time.Second)
	if err := poll(); !errors.Is(err, oauth2.ErrSlowDown) {
		t.Fatalf("expected slow_down after interval backoff, got %v", err)
	}
	// Poll 16 seconds later -> authorization_pending again (after 5s -> 10s -> 15s backoff)
	now = now.Add(16 * time.Second)
	if err := poll(); !errors.Is(err, oauth2.ErrAuthorizationPending) {
		t.Fatalf("expected authorization_pending after waiting backoff interval, got %v", err)
	}

	// Approve device code.
	if err := authServer.CompleteDeviceAuthorizationRequest(context.Background(), devBody.DeviceCode, "user-1", true); err != nil {
		t.Fatalf("complete device auth: %v", err)
	}
	tokRec := httptest.NewRecorder()
	if err := authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type":  {oauth2.GrantTypeDeviceCode},
		"client_id":   {"pub-client"},
		"device_code": {devBody.DeviceCode},
	}, "", ""), tokRec); err != nil {
		t.Fatalf("device token exchange failed: %v", err)
	}
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", tokRec.Code)
	}

	// Reusing device code fails (revoked).
	if err := poll(); !errors.Is(err, oauth2.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on revoked device code, got %v", err)
	}
}

func TestImplicitGrantAndMiddlewareAndRedirectURIValidation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, resServer, _ := setupTestServer(t, &now)

	impGrant, err := oauth2.NewImplicitGrant(30 * time.Minute)
	if err != nil {
		t.Fatalf("new implicit grant: %v", err)
	}
	_ = authServer.EnableGrantType(impGrant, 30*time.Minute)
	_ = authServer.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)

	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=token&client_id=pub-client&scope=read&state=st1", nil)
	authReq, err := authServer.ValidateAuthorizationRequest(req)
	if err != nil {
		t.Fatalf("validate implicit request: %v", err)
	}
	authReq.User = oauth2.UserEntity{ID: "user-1"}
	authReq.AuthorizationApproved = true
	rec := httptest.NewRecorder()
	if err := authServer.CompleteAuthorizationRequest(context.Background(), authReq, rec); err != nil {
		t.Fatalf("complete implicit request: %v", err)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	frag, _ := url.ParseQuery(loc.Fragment)
	if frag.Get("access_token") == "" || frag.Get("token_type") != "Bearer" || frag.Get("state") != "st1" {
		t.Fatalf("unexpected implicit redirect fragment: %s", loc.Fragment)
	}

	// Redirect URI security bounds: exact match, loopback port variation, no prefix/userinfo/javascript/CRLF.
	v := oauth2.NewRedirectURIValidator([]string{
		"https://app.example.test/callback",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:8080/cb",
		"urn:ietf:wg:oauth:2.0:oob",
		"com.example.app:/oauth2redirect",
	})
	cases := []struct {
		uri  string
		want bool
	}{
		{"https://app.example.test/callback", true},
		{"https://app.example.test/callback/extra", false},
		{"https://app.example.test/callback?x=1", false},
		{"https://app.example.test/callback#frag", false},
		{"http://127.0.0.1:9999/cb", true},
		{"http://127.0.0.1:9999/other", false},
		{"http://[::1]:4444/cb", true},
		{"http://127.0.0.1@evil.example/cb", false},
		{"https://127.0.0.1:9999/cb", false},
		{"urn:ietf:wg:oauth:2.0:oob", true},
		{"com.example.app:/oauth2redirect", true},
		{"javascript:alert(1)", false},
		{"https://app.example.test/callback\r\nX-Injected: 1", false},
	}
	for _, tc := range cases {
		if got := v.ValidateRedirectURI(tc.uri); got != tc.want {
			t.Errorf("ValidateRedirectURI(%q) = %v, want %v", tc.uri, got, tc.want)
		}
	}

	// Middleware end-to-end.
	tokenHandler := oauth2.AuthorizationServerMiddleware(authServer)(nil)
	tokRec := httptest.NewRecorder()
	tokenHandler.ServeHTTP(tokRec, postForm("/oauth/token", url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"read"},
	}, "cc-only", "machine-secret"))
	if tokRec.Code != http.StatusOK {
		t.Fatalf("middleware token endpoint failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	protected := oauth2.ResourceServerMiddleware(resServer)(
		oauth2.RequireScopesMiddleware("read")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := oauth2.TokenFromContext(r.Context())
			if !ok || tok.ClientID != "cc-only" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		})),
	)

	okRec := httptest.NewRecorder()
	okReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	okReq.Header.Set("Authorization", "bEaReR "+tokResp.AccessToken)
	protected.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on protected endpoint, got %d", okRec.Code)
	}

	// Missing required scope returns 401 access_denied.
	adminProtected := oauth2.ResourceServerMiddleware(resServer)(
		oauth2.RequireScopesMiddleware("admin")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)
	deniedRec := httptest.NewRecorder()
	adminProtected.ServeHTTP(deniedRec, okReq)
	if deniedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing scope, got %d", deniedRec.Code)
	}
}
