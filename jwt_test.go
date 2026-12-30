package oauth2server_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func TestJWTSignAndVerifyRSAAndECDSA(t *testing.T) {
	t.Parallel()
	_, _, privRSA, pubRSA := generateTestRSAKeys(t)

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	tok := &oauth2.AccessTokenEntity{}
	tok.SetIdentifier("tok-123")
	tok.SetClient(&oauth2.ClientEntity{ID: "client-1"})
	tok.SetUserIdentifier("user-42")
	tok.AddScope(oauth2.ScopeEntity{ID: "read"})
	tok.AddScope(oauth2.ScopeEntity{ID: "write"})
	tok.SetExpiry(now.Add(time.Hour))

	raw, err := oauth2.SignAccessToken(tok, privRSA, oauth2.WithJWTClock(clock), oauth2.WithJWTKeyID("key-1"))
	if err != nil {
		t.Fatalf("sign rsa jwt: %v", err)
	}

	claims, err := oauth2.VerifyAccessToken(raw, pubRSA, oauth2.WithVerifyClock(clock))
	if err != nil {
		t.Fatalf("verify rsa jwt: %v", err)
	}
	if claims.TokenID != "tok-123" || claims.ClientID != "client-1" || claims.Subject != "user-42" || claims.KeyID != "key-1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if len(claims.Scopes) != 2 || claims.Scopes[0] != "read" || claims.Scopes[1] != "write" {
		t.Fatalf("unexpected scopes: %v", claims.Scopes)
	}

	// Expired token rejected; accepted within leeway.
	if _, err := oauth2.VerifyAccessToken(raw, pubRSA, oauth2.WithVerifyClock(func() time.Time { return now.Add(time.Hour) })); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
	if _, err := oauth2.VerifyAccessToken(raw, pubRSA, oauth2.WithVerifyClock(func() time.Time { return now.Add(time.Hour + time.Second) }), oauth2.WithVerifyLeeway(5*time.Second)); err != nil {
		t.Fatalf("expected token within leeway to pass: %v", err)
	}

	// ECDSA ES256.
	ecRaw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPriv, _ := oauth2.CryptKeyFromPrivateKey(ecRaw)
	ecPub, _ := ecPriv.PublicKey()
	rawEC, err := oauth2.SignAccessToken(tok, ecPriv, oauth2.WithJWTClock(clock), oauth2.WithJWTAlgorithm(oauth2.AlgES256))
	if err != nil {
		t.Fatalf("sign ec jwt: %v", err)
	}
	if _, err := oauth2.VerifyAccessToken(rawEC, ecPub, oauth2.WithVerifyClock(clock), oauth2.WithVerifyAlgorithm(oauth2.AlgES256)); err != nil {
		t.Fatalf("verify ec jwt: %v", err)
	}
}

func TestJWTRejectsAlgNoneAndAlgConfusionAndCrit(t *testing.T) {
	t.Parallel()
	_, pubPEM, _, pubRSA := generateTestRSAKeys(t)

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	payload, _ := json.Marshal(map[string]any{
		"aud": "client-1", "jti": "tok-1", "sub": "user-1",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"scopes": []string{"read"},
	})
	pB64 := base64.RawURLEncoding.EncodeToString(payload)

	// 1. alg: none
	hNone := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"none"}`))
	if _, err := oauth2.VerifyAccessToken(hNone+"."+pB64+".", pubRSA); err == nil {
		t.Fatal("expected alg:none to be rejected")
	}
	if _, err := oauth2.VerifyAccessToken(hNone+"."+pB64+".AAAA", pubRSA); err == nil {
		t.Fatal("expected alg:none with dummy sig to be rejected")
	}

	// 2. HS256 algorithm confusion signed with RSA public key PEM
	hHS256 := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"HS256"}`))
	signingInput := hHS256 + "." + pB64
	mac := hmac.New(sha256.New, []byte(pubPEM))
	mac.Write([]byte(signingInput))
	hsToken := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := oauth2.VerifyAccessToken(hsToken, pubRSA); err == nil {
		t.Fatal("expected HS256 algorithm confusion token to be rejected")
	}

	// 3. crit header rejected
	hCrit := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256","crit":["exp"]}`))
	if _, err := oauth2.VerifyAccessToken(hCrit+"."+pB64+".AAAA", pubRSA); err == nil {
		t.Fatal("expected crit header to be rejected")
	}

	// 4. duplicate JSON key in header rejected
	hDup := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256","alg":"RS256"}`))
	if _, err := oauth2.VerifyAccessToken(hDup+"."+pB64+".AAAA", pubRSA); err == nil {
		t.Fatal("expected duplicate JSON header key to be rejected")
	}
}

func TestExpirationPolicy(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := oauth2.CryptKeyFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode([]byte(`{"jti":"test","aud":"app","sub":"user"}`))
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := input + "." + encode(sig)
	if _, err := oauth2.VerifyAccessToken(raw, pub); err == nil {
		t.Fatal("expected exp requirement")
	}
	if _, err := oauth2.VerifyAccessToken(raw, pub, oauth2.WithVerifyRequireExpiration(false)); err != nil {
		t.Fatal(err)
	}
}
