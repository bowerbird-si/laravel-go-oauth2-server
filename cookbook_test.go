package oauth2server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

// TestCookbookExtraParamsAndEvents backs Cookbook Recipe 4.
func TestCookbookExtraParamsAndEvents(t *testing.T) {
	t.Parallel()
	_, _, privKey, _ := generateTestRSAKeys(t)
	encKey, _ := oauth2.GenerateDefuseKey()
	store := oauth2.NewMemoryStore()
	store.AddScope("read")
	store.AddScope("write")
	store.AddClient(&oauth2.ClientEntity{ID: "svc", Confidential: true}, "svc-secret")

	rt := oauth2.NewBearerTokenResponse()
	rt.ExtraParams = func(token oauth2.AccessToken) map[string]any {
		ids := make([]string, 0, len(token.Scopes()))
		for _, s := range token.Scopes() {
			ids = append(ids, s.Identifier())
		}
		return map[string]any{"scope": strings.Join(ids, " ")}
	}

	var issuedID string
	var authFailures int
	emitter := oauth2.NewEventEmitter()
	emitter.AddListener(oauth2.EventClientAuthenticationFailed, func(oauth2.Event) {
		authFailures++
	}, oauth2.ListenerPriorityHigh)
	emitter.AddListener(oauth2.EventAccessTokenIssued, func(ev oauth2.Event) {
		if tokEv, ok := ev.(*oauth2.RequestAccessTokenEvent); ok {
			issuedID = tokEv.AccessToken().Identifier()
		}
	})

	srv, err := oauth2.NewAuthorizationServer(
		store, store, store, privKey, encKey,
		oauth2.WithResponseType(rt),
		oauth2.WithEmitter(emitter),
	)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	_ = srv.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)

	// Failed auth triggers listener.
	_ = srv.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type": {"client_credentials"},
	}, "svc", "wrong"), httptest.NewRecorder())
	if authFailures != 1 {
		t.Fatalf("expected 1 auth failure event, got %d", authFailures)
	}

	// Successful request emits access_token.issued and includes extra scope param.
	rec := httptest.NewRecorder()
	if err := srv.RespondToAccessTokenRequest(postForm("/oauth/token", url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"read write"},
	}, "svc", "svc-secret"), rec); err != nil {
		t.Fatalf("token request: %v", err)
	}
	if rec.Code != http.StatusOK || issuedID == "" {
		t.Fatalf("expected 200 and non-empty issued token id, got %d %q", rec.Code, issuedID)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["scope"] != "read write" || body["token_type"] != "Bearer" {
		t.Fatalf("unexpected response body: %v", body)
	}
}
