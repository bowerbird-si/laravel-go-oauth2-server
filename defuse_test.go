package oauth2server_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

func TestDefuseKeySerializationAndRoundTrip(t *testing.T) {
	t.Parallel()

	key, err := oauth2.GenerateDefuseKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ascii, err := key.SaveToASCIISafeString()
	if err != nil {
		t.Fatalf("save ascii key: %v", err)
	}
	if !strings.HasPrefix(ascii, "def00000") || len(ascii) != 136 {
		t.Fatalf("unexpected defuse key format: len=%d prefix=%q", len(ascii), ascii[:8])
	}

	// Trailing whitespace (CR, LF, space, tab, NUL) must be trimmed like Defuse.
	parsed, err := oauth2.ParseDefuseKey(ascii + " \t\r\n\x00")
	if err != nil {
		t.Fatalf("parse defuse key: %v", err)
	}

	plaintext := []byte(`{"client_id":"c1","auth_code_id":"abc","scopes":["read"]}`)
	ct, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(ct, "def50200") {
		t.Fatalf("expected def50200 v2.0 header, got %q", ct[:8])
	}

	got, err := parsed.Decrypt(ct)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, plaintext)
	}

	// Tampering any byte must fail HMAC verification.
	raw, _ := hex.DecodeString(ct)
	raw[len(raw)-1] ^= 0x01
	if _, err := parsed.Decrypt(hex.EncodeToString(raw)); err == nil {
		t.Fatal("expected tampered MAC to fail decryption")
	}

	raw2, _ := hex.DecodeString(ct)
	raw2[4+32+16] ^= 0x80
	if _, err := parsed.Decrypt(hex.EncodeToString(raw2)); err == nil {
		t.Fatal("expected tampered ciphertext byte to fail decryption")
	}

	// Wrong key fails.
	otherKey, _ := oauth2.GenerateDefuseKey()
	if _, err := otherKey.Decrypt(ct); err == nil {
		t.Fatal("expected wrong key to fail decryption")
	}

	// Corrupted key checksum fails.
	badASCII := ascii[:len(ascii)-2] + "ff"
	if badASCII == ascii {
		badASCII = ascii[:len(ascii)-2] + "00"
	}
	if _, err := oauth2.ParseDefuseKey(badASCII); !errors.Is(err, oauth2.ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for corrupted checksum, got %v", err)
	}
}

func TestDefusePasswordRoundTripAndBounds(t *testing.T) {
	t.Parallel()

	key, err := oauth2.NewEncryptionKeyFromPassword("synthetic-test-passphrase-12345")
	if err != nil {
		t.Fatalf("new password key: %v", err)
	}
	plaintext := []byte(`{"refresh_token_id":"rt-1","client_id":"client-1"}`)
	ct, err := key.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt with password: %v", err)
	}
	got, err := key.Decrypt(ct)
	if err != nil {
		t.Fatalf("decrypt with password: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("mismatch: got %q want %q", got, plaintext)
	}

	wrong, _ := oauth2.NewEncryptionKeyFromPassword("wrong-passphrase")
	if _, err := wrong.Decrypt(ct); err == nil {
		t.Fatal("expected wrong password to fail")
	}

	// Oversized ciphertext rejected before PBKDF2 / hex decode.
	bounded := key.WithMaxCiphertextBytes(128)
	huge := strings.Repeat("aa", 200)
	if _, err := bounded.Decrypt(huge); err == nil {
		t.Fatal("expected oversized ciphertext to be rejected")
	}
}
