package oauth2server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func TestOpenRedirectAndErrorHeaders(t *testing.T) {
	t.Parallel()

	// Unsafe redirect URI on ServerError must NOT produce a 302 Location redirect.
	for _, unsafeURI := range []string{
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"https://app.example.test/cb\r\nSet-Cookie: evil=1",
		"/relative/path",
	} {
		rec := httptest.NewRecorder()
		err := oauth2.AccessDenied("denied", unsafeURI, nil)
		_ = err.WriteHTTPResponse(rec, false)
		if rec.Code == http.StatusFound || rec.Header().Get("Location") != "" {
			t.Fatalf("unsafe redirect %q produced Location header %q (status %d)", unsafeURI, rec.Header().Get("Location"), rec.Code)
		}
	}

	// WWW-Authenticate header rules on invalid_client.
	reqBasic := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	reqBasic.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	if got := oauth2.InvalidClient(reqBasic).HTTPHeaders().Get("WWW-Authenticate"); got != `Basic realm="OAuth"` {
		t.Fatalf("expected Basic WWW-Authenticate, got %q", got)
	}

	reqBearer := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	reqBearer.Header.Set("Authorization", "Bearer abc")
	if got := oauth2.InvalidClient(reqBearer).HTTPHeaders().Get("WWW-Authenticate"); got != `Bearer realm="OAuth"` {
		t.Fatalf("expected Bearer WWW-Authenticate, got %q", got)
	}

	reqEmpty := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	reqEmpty.Header.Set("Authorization", "")
	if got := oauth2.InvalidClient(reqEmpty).HTTPHeaders().Get("WWW-Authenticate"); got != "" {
		t.Fatalf("expected no WWW-Authenticate on empty Authorization header, got %q", got)
	}

	// InvalidScope HTML escaping matches PHP htmlspecialchars ENT_QUOTES double_encode=false.
	scopeErr := oauth2.InvalidScope(`a<b>"c"'d'&e&amp;`, "")
	wantHint := "Check the `a&lt;b&gt;&quot;c&quot;&#039;d&#039;&amp;e&amp;` scope"
	if scopeErr.Hint != wantHint {
		t.Fatalf("got hint %q, want %q", scopeErr.Hint, wantHint)
	}
}

func TestPKCEDowngradeAndPlainOptIn(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, _, store := setupTestServer(t, &now)

	acGrant, err := oauth2.NewAuthCodeGrant(store, store, 10*time.Minute, oauth2.WithAllowPlainCodeChallenge(true))
	if err != nil {
		t.Fatalf("new auth code grant: %v", err)
	}
	_ = authServer.EnableGrantType(acGrant, time.Hour)

	// 1. Confidential client without PKCE -> sending code_verifier at token endpoint must fail (PKCE downgrade).
	reqAuth := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=conf-client&redirect_uri="+url.QueryEscape("https://app.example.test/callback")+"&scope=read", nil)
	authReq, err := authServer.ValidateAuthorizationRequest(reqAuth)
	if err != nil {
		t.Fatalf("validate confidential auth req: %v", err)
	}
	authReq.User = oauth2.UserEntity{ID: "user-1"}
	authReq.AuthorizationApproved = true
	rec := httptest.NewRecorder()
	if err := authServer.CompleteAuthorizationRequest(context.Background(), authReq, rec); err != nil {
		t.Fatalf("complete auth req: %v", err)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	code := loc.Query().Get("code")

	downgradeReq := postForm("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"redirect_uri":  {"https://app.example.test/callback"},
		"code":          {code},
		"code_verifier": {strings.Repeat("x", 43)},
	}, "conf-client", "top-secret-value")
	if err := authServer.RespondToAccessTokenRequest(downgradeReq, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest on PKCE downgrade, got %v", err)
	}

	// 2. Plain PKCE succeeds when explicitly enabled via WithAllowPlainCodeChallenge(true).
	verifier := strings.Repeat("p", 43)
	plainReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=pub-client&code_challenge="+verifier+"&code_challenge_method=plain", nil)
	plainAuthReq, err := authServer.ValidateAuthorizationRequest(plainReq)
	if err != nil {
		t.Fatalf("validate plain PKCE req: %v", err)
	}
	plainAuthReq.User = oauth2.UserEntity{ID: "user-1"}
	plainAuthReq.AuthorizationApproved = true
	plainRec := httptest.NewRecorder()
	if err := authServer.CompleteAuthorizationRequest(context.Background(), plainAuthReq, plainRec); err != nil {
		t.Fatalf("complete plain PKCE: %v", err)
	}
	plainLoc, _ := url.Parse(plainRec.Header().Get("Location"))
	tokRec := httptest.NewRecorder()
	if err := authServer.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"pub-client"},
		"code":          {plainLoc.Query().Get("code")},
		"code_verifier": {verifier},
	}, "", ""), tokRec); err != nil {
		t.Fatalf("exchange plain PKCE failed: %v", err)
	}
}

func TestBoundedTTLsAndCollisionRetryAndEventPriority(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	authServer, _, store := setupTestServer(t, &now)

	// Exceeding max access token TTL fails EnableGrantType.
	if err := authServer.EnableGrantType(oauth2.NewClientCredentialsGrant(), 365*24*time.Hour); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for unbounded access token TTL, got %v", err)
	}

	// Event priority ordering.
	var order []string
	emitter := oauth2.NewEventEmitter()
	emitter.AddListener(oauth2.EventAccessTokenIssued, func(oauth2.Event) { order = append(order, "low") }, oauth2.ListenerPriorityLow)
	emitter.AddListener(oauth2.EventAccessTokenIssued, func(oauth2.Event) { order = append(order, "high") }, oauth2.ListenerPriorityHigh)
	emitter.AddListener(oauth2.EventAccessTokenIssued, func(oauth2.Event) { order = append(order, "normal") }, oauth2.ListenerPriorityNormal)
	emitter.Emit(oauth2.NewRequestEvent(oauth2.EventAccessTokenIssued, nil))
	if strings.Join(order, ",") != "high,normal,low" {
		t.Fatalf("unexpected listener order: %v", order)
	}

	// ExtraParams cannot overwrite standard OAuth fields.
	rt := oauth2.NewBearerTokenResponse()
	rt.ExtraParams = func(oauth2.AccessToken) map[string]any {
		return map[string]any{
			"token_type": "Fake",
			"custom_key": "custom_val",
		}
	}
	_, _, priv, _ := generateTestRSAKeys(t)
	ek, _ := oauth2.GenerateDefuseKey()
	srv2, err := oauth2.NewAuthorizationServer(store, store, store, priv, ek, oauth2.WithResponseType(rt), oauth2.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new server with extra params: %v", err)
	}
	_ = srv2.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)
	rec := httptest.NewRecorder()
	if err := srv2.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "cc-only", "machine-secret"), rec); err != nil {
		t.Fatalf("token request failed: %v", err)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["token_type"] != "Bearer" || body["custom_key"] != "custom_val" {
		t.Fatalf("unexpected bearer response body: %v", body)
	}
}

type collidingAccessTokenRepo struct {
	*oauth2.MemoryStore
	failuresRemaining int
}

func (c *collidingAccessTokenRepo) PersistNewAccessToken(ctx context.Context, tok oauth2.AccessToken) error {
	if c.failuresRemaining > 0 {
		c.failuresRemaining--
		return oauth2.ErrUniqueTokenIdentifier
	}
	return c.MemoryStore.PersistNewAccessToken(ctx, tok)
}

func TestUniqueTokenIdentifierCollisionRetry(t *testing.T) {
	t.Parallel()
	_, _, priv, _ := generateTestRSAKeys(t)
	ek, _ := oauth2.GenerateDefuseKey()
	base := oauth2.NewMemoryStore()
	base.AddScope("read")
	base.AddClient(&oauth2.ClientEntity{ID: "c1", Confidential: true}, "s1")

	repo := &collidingAccessTokenRepo{MemoryStore: base, failuresRemaining: 3}
	srv, _ := oauth2.NewAuthorizationServer(base, repo, base, priv, ek)
	_ = srv.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)
	rec := httptest.NewRecorder()
	if err := srv.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "c1", "s1"), rec); err != nil {
		t.Fatalf("expected retry to succeed after 3 collisions, got %v", err)
	}

	// Exhausting all 10 attempts returns ErrUniqueTokenIdentifier.
	repoExhaust := &collidingAccessTokenRepo{MemoryStore: base, failuresRemaining: 20}
	srv2, _ := oauth2.NewAuthorizationServer(base, repoExhaust, base, priv, ek)
	_ = srv2.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)
	if err := srv2.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "c1", "s1"), httptest.NewRecorder()); !errors.Is(err, oauth2.ErrUniqueTokenIdentifier) {
		t.Fatalf("expected ErrUniqueTokenIdentifier after 10 collisions, got %v", err)
	}
}

func TestSharedStoreConsumption(t *testing.T) {
	store := oauth2.NewMemoryStore()
	for _, consume := range []func(context.Context, string) (bool, error){store.ConsumeAuthCode, store.ConsumeDeviceCode, store.ConsumeRefreshToken} {
		start := make(chan struct{})
		winners := make(chan bool, 16)
		for range 16 {
			go func() {
				<-start
				used, err := consume(t.Context(), "shared")
				if err != nil {
					t.Error(err)
				}
				winners <- !used
			}()
		}
		close(start)
		count := 0
		for range 16 {
			if <-winners {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("got %d successful claims", count)
		}
	}
}

func TestLoopbackCallbackBytes(t *testing.T) {
	v := oauth2.NewRedirectURIValidator([]string{"http://127.0.0.1/cb"})
	for _, uri := range []string{"http://127.1:8080/cb", "http://127.0.0.1:8080/a/../cb", "http://127.0.0.1:8080/%63b", "http://127.0.0.1:/cb", "http://[127.0.0.1]/cb"} {
		if v.ValidateRedirectURI(uri) {
			t.Errorf("accepted %s", uri)
		}
	}
}

func TestClientRegistrationReplacement(t *testing.T) {
	store := oauth2.NewMemoryStore()
	client := &oauth2.ClientEntity{ID: "test", Confidential: true}
	store.AddClient(client, "first")
	store.AddClient(client, "")
	if valid, err := store.ValidateClient(t.Context(), client.ID, "first", ""); valid || err != nil {
		t.Fatalf("validation after replacement = %v, %v", valid, err)
	}
}

func TestRepositoryTransitions(t *testing.T) {
	ctx := t.Context()
	store := oauth2.NewMemoryStore()
	now := time.Unix(50, 0)
	d, _ := store.NewDeviceCode(ctx)
	d.SetIdentifier("id")
	d.SetExpiry(now)
	if err := store.PersistDeviceCode(ctx, d); err != nil {
		t.Fatal(err)
	}
	if ok, _ := store.DecideDeviceCode(ctx, "id", "a", true, now.Add(time.Second)); ok {
		t.Fatal("expired")
	}
	if ok, _ := store.DecideDeviceCode(ctx, "id", "b", false, now); !ok {
		t.Fatal("decision")
	}
	_, _ = store.PollDeviceCode(ctx, "id", now, 5)
	if ok, _ := store.DecideDeviceCode(ctx, "id", "a", true, now); ok {
		t.Fatal("second decision")
	}
	got, _ := store.GetDeviceCode(ctx, "id")
	if got.UserIdentifier() != "b" || got.UserApproved() || got.LastPolledAt() != nil {
		t.Fatal("decision changed")
	}
	if _, err := store.CloseFamily(ctx, "root"); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.RecordTokens(ctx, "root", oauth2.TokenPair{AccessID: "a"}); ok || err != nil {
		t.Fatal("expected closed family")
	}
}
func TestRegistrationAndRequestFormat(t *testing.T) {
	now := time.Now()
	srv, _, store := setupTestServer(t, &now)
	grant, _ := oauth2.NewAuthCodeGrant(store, store, 48*time.Hour)
	if err := srv.EnableGrantType(grant, time.Hour); !errors.Is(err, oauth2.ErrInvalidConfig) {
		t.Fatal("expected TTL error")
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(`{"scope":["read"]}`))
	req.Header.Set("Content-Type", "application/json")
	if err := srv.RespondToAccessTokenRequest(req, httptest.NewRecorder()); !errors.Is(err, oauth2.ErrInvalidRequest) {
		t.Fatal(err)
	}
	if !(&oauth2.AuthenticatedToken{UserID: "app", ClientID: "app"}).IsClientToken() {
		t.Fatal("expected client subject")
	}
}

func TestPollWholeSeconds(t *testing.T) {
	ctx := t.Context()
	store := oauth2.NewMemoryStore()
	d, err := store.NewDeviceCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d.SetIdentifier("clock")
	d.SetExpiry(time.Unix(200, 0))
	d.SetInterval(5)
	if err := store.PersistDeviceCode(ctx, d); err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{time.Unix(100, 900_000_000), time.Unix(105, 100_000_000)} {
		if early, err := store.PollDeviceCode(ctx, "clock", now, 5); err != nil || early {
			t.Fatalf("poll at %v: early=%t err=%v", now, early, err)
		}
	}
}
