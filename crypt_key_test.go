package oauth2server_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func generateTestRSAKeys(t *testing.T) (privPEM, pubPEM string, priv *oauth2.CryptKey, pub *oauth2.CryptKey) {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(raw)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&raw.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	priv, err = oauth2.NewCryptKey(privPEM)
	if err != nil {
		t.Fatalf("load private crypt key: %v", err)
	}
	pub, err = oauth2.NewCryptKey(pubPEM)
	if err != nil {
		t.Fatalf("load public crypt key: %v", err)
	}
	return privPEM, pubPEM, priv, pub
}

func TestCryptKeyInlineAndCRLF(t *testing.T) {
	t.Parallel()
	privPEM, pubPEM, _, _ := generateTestRSAKeys(t)

	crlfPEM := strings.ReplaceAll(privPEM, "\n", "\r\n")
	k, err := oauth2.NewCryptKey(crlfPEM)
	if err != nil {
		t.Fatalf("expected CRLF PEM to load: %v", err)
	}
	if !k.IsPrivate() || !k.IsPublic() || k.KeyType() != oauth2.KeyTypeRSA || k.KeyPath() != "" {
		t.Fatalf("unexpected key state: private=%v public=%v type=%q path=%q", k.IsPrivate(), k.IsPublic(), k.KeyType(), k.KeyPath())
	}

	pk, err := oauth2.NewCryptKey(pubPEM)
	if err != nil {
		t.Fatalf("load public key: %v", err)
	}
	if pk.IsPrivate() || !pk.IsPublic() {
		t.Fatalf("expected public-only key")
	}
}

func TestCryptKeyFileAndPermissions(t *testing.T) {
	t.Parallel()
	privPEM, _, _, _ := generateTestRSAKeys(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "private.key")
	if err := os.WriteFile(path, []byte(privPEM), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	k, err := oauth2.NewCryptKey(path)
	if err != nil {
		t.Fatalf("load key file: %v", err)
	}
	if k.KeyPath() != "file://"+path {
		t.Fatalf("got path %q, want %q", k.KeyPath(), "file://"+path)
	}
	if k.PermissionWarned() {
		t.Fatalf("did not expect permission warning for 0600 file")
	}

	// File URI form.
	k2, err := oauth2.NewCryptKey("file://" + path)
	if err != nil || k2.KeyPath() != "file://"+path {
		t.Fatalf("load file:// key failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		loosePath := filepath.Join(dir, "loose.key")
		if err := os.WriteFile(loosePath, []byte(privPEM), 0o644); err != nil {
			t.Fatalf("write loose key: %v", err)
		}
		if err := os.Chmod(loosePath, 0o644); err != nil {
			t.Fatalf("chmod loose key: %v", err)
		}
		var warned bool
		var warnedMode fs.FileMode
		kLoose, err := oauth2.NewCryptKey(loosePath, oauth2.WithStrictKeyPermissions(false), oauth2.WithPermissionWarningHandler(func(_ string, mode fs.FileMode) {
			warned = true
			warnedMode = mode
		}))
		if err != nil {
			t.Fatalf("non-strict loose permissions should warn, not fail: %v", err)
		}
		if !warned || !kLoose.PermissionWarned() || warnedMode != 0o644 {
			t.Fatalf("expected permission warning for 0644, got warned=%v mode=%o", warned, warnedMode)
		}

		if _, err := oauth2.NewCryptKey(loosePath); !errors.Is(err, oauth2.ErrInvalidKey) {
			t.Fatalf("expected ErrInvalidKey in strict permission mode, got %v", err)
		}
	}
}

func TestCryptKeyRejectsWeakRSAAndInvalid(t *testing.T) {
	t.Parallel()
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate weak rsa: %v", err)
	}
	if _, err := oauth2.CryptKeyFromPrivateKey(weak); !errors.Is(err, oauth2.ErrInvalidKey) {
		t.Fatalf("expected weak 1024-bit RSA key to be rejected, got %v", err)
	}
	if _, err := oauth2.NewCryptKey("not-a-valid-key-or-file"); !errors.Is(err, oauth2.ErrInvalidKey) {
		t.Fatalf("expected invalid key error, got %v", err)
	}
}

func TestCryptKeyECDSA(t *testing.T) {
	t.Parallel()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	k, err := oauth2.CryptKeyFromPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("wrap ec key: %v", err)
	}
	if k.KeyType() != oauth2.KeyTypeEC || k.DefaultAlgorithm() != oauth2.AlgES256 {
		t.Fatalf("unexpected ec key metadata: type=%q alg=%q", k.KeyType(), k.DefaultAlgorithm())
	}
}

func TestCryptKeyAndEncryptionKeyRedaction(t *testing.T) {
	t.Parallel()
	_, _, priv, _ := generateTestRSAKeys(t)
	ek, err := oauth2.GenerateDefuseKey()
	if err != nil {
		t.Fatalf("generate defuse key: %v", err)
	}

	for _, s := range []string{
		priv.String(),
		priv.GoString(),
		fmt.Sprintf("%v", priv),
		fmt.Sprintf("%#v", priv),
		ek.String(),
		ek.GoString(),
		fmt.Sprintf("%v", ek),
		fmt.Sprintf("%#v", ek),
	} {
		if s != "[REDACTED]" {
			t.Fatalf("expected [REDACTED], got %q", s)
		}
	}

	if priv.LogValue().Kind() != slog.KindString || priv.LogValue().String() != "[REDACTED]" {
		t.Fatalf("unexpected slog value: %v", priv.LogValue())
	}
	if ek.LogValue().Kind() != slog.KindString || ek.LogValue().String() != "[REDACTED]" {
		t.Fatalf("unexpected slog value: %v", ek.LogValue())
	}

	jb, err := json.Marshal(priv)
	if err != nil || string(jb) != `"[REDACTED]"` {
		t.Fatalf("unexpected JSON marshal for CryptKey: %s err=%v", jb, err)
	}
	jb2, err := json.Marshal(ek)
	if err != nil || string(jb2) != `"[REDACTED]"` {
		t.Fatalf("unexpected JSON marshal for EncryptionKey: %s err=%v", jb2, err)
	}
}
