package oauth2server_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func FuzzVerifyAccessToken(f *testing.F) {
	_, _, _, pub := generateTestRSAKeys(&testing.T{})
	f.Add("")
	f.Add("not-a-jwt")
	f.Add("a.b.c")
	f.Add("eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.")
	f.Add("eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.AAAA")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = oauth2.VerifyAccessToken(raw, pub)
	})
}

func FuzzDefuseDecrypt(f *testing.F) {
	key, _ := oauth2.GenerateDefuseKey()
	ct, _ := key.Encrypt([]byte(`{"auth_code_id":"abc"}`))
	f.Add("")
	f.Add("def50200")
	f.Add("zzzz")
	f.Add(ct)
	f.Fuzz(func(_ *testing.T, ciphertext string) {
		_, _ = key.Decrypt(ciphertext)
	})
}

func FuzzParseDefuseKey(f *testing.F) {
	key, _ := oauth2.GenerateDefuseKey()
	ascii, _ := key.SaveToASCIISafeString()
	f.Add("")
	f.Add("def00000")
	f.Add(ascii)
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = oauth2.ParseDefuseKey(raw)
	})
}

func FuzzRedirectURIValidator(f *testing.F) {
	v := oauth2.NewRedirectURIValidator([]string{
		"https://app.example.test/callback",
		"http://127.0.0.1:8080/cb",
		"http://[::1]:8080/cb",
	})
	f.Add("")
	f.Add("https://app.example.test/callback")
	f.Add("http://127.0.0.1:9999/cb")
	f.Add("http://127.0.0.1@evil.example/cb")
	f.Add("javascript:alert(1)")
	f.Add("https://app.example.test/callback\r\nX-Test: 1")
	f.Fuzz(func(_ *testing.T, candidate string) {
		_ = v.ValidateRedirectURI(candidate)
	})
}

func FuzzBearerTokenValidator(f *testing.F) {
	_, _, _, pub := generateTestRSAKeys(&testing.T{})
	store := oauth2.NewMemoryStore()
	rs, _ := oauth2.NewResourceServer(store, pub)
	f.Add("")
	f.Add("Bearer ")
	f.Add("Bearer a.b.c")
	f.Add("Basic dXNlcjpwYXNz")
	f.Fuzz(func(_ *testing.T, authHeader string) {
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		_, _, _ = rs.ValidateAuthenticatedRequest(req)
	})
}

func FuzzPKCEVerify(f *testing.F) {
	s256 := oauth2.S256Verifier{}
	plain := oauth2.PlainVerifier{}
	f.Add("", "")
	f.Add("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~", "invalid")
	f.Fuzz(func(_ *testing.T, verifier, challenge string) {
		_ = oauth2.ValidCodeVerifier(verifier)
		_ = oauth2.ValidCodeChallenge(challenge)
		_ = s256.VerifyCodeChallenge(verifier, challenge)
		_ = plain.VerifyCodeChallenge(verifier, challenge)
	})
}
