package oauth2server_test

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

func ExampleAuthorizationServer() {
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
	// Output:
	// Bearer demo-client [read]
}
