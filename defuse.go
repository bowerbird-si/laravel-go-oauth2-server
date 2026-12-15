package oauth2server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const (
	defuseKeyByteSize        = 32
	defuseSaltByteSize       = 32
	defuseBlockByteSize      = 16
	defuseMACByteSize        = 32
	defuseHeaderSize         = 4
	defuseMinCiphertextBytes = defuseHeaderSize + defuseSaltByteSize + defuseBlockByteSize + defuseMACByteSize // 84 bytes
	defusePBKDF2Iterations   = 100_000
	defuseEncryptionInfo     = "DefusePHP|V2|KeyForEncryption"
	defuseAuthenticationInfo = "DefusePHP|V2|KeyForAuthentication"
	defuseChecksumSize       = 32
)

var (
	defuseCurrentVersion = [4]byte{0xDE, 0xF5, 0x02, 0x00}
	defuseKeyVersion     = [4]byte{0xDE, 0xF0, 0x00, 0x00}
)

// Cipher encrypts and decrypts opaque authorization code and refresh token payloads.
//
// PHP equivalent: League\OAuth2\Server\CryptTrait.
type Cipher interface {
	Encrypt(plaintext []byte) (string, error)
	Decrypt(ciphertext string) ([]byte, error)
}

type encryptionKeyKind uint8

const (
	encryptionKeyUnset encryptionKeyKind = iota
	encryptionKeyRaw
	encryptionKeyPassword
)

// EncryptionKey encrypts and decrypts payloads using the Defuse php-encryption
// v2.0 authenticated encryption format (AES-256-CTR + HMAC-SHA256 + HKDF-SHA256,
// plus PBKDF2-HMAC-SHA256 for password keys). All formatting and logging methods
// redact key material.
//
// PHP equivalent: Defuse\Crypto\Key or string encryption key passed to AuthorizationServer.
type EncryptionKey struct {
	kind     encryptionKeyKind
	raw      []byte
	password string
	maxBytes int
}

// NewEncryptionKeyFromPassword creates a password-based EncryptionKey matching
// Defuse\Crypto\Crypto::encryptWithPassword / decryptWithPassword.
func NewEncryptionKeyFromPassword(password string) (EncryptionKey, error) {
	if password == "" {
		return EncryptionKey{}, fmt.Errorf("%w: encryption password must not be empty", ErrInvalidKey)
	}
	return EncryptionKey{
		kind:     encryptionKeyPassword,
		password: password,
		maxBytes: DefaultMaxEncryptedTokenBytes,
	}, nil
}

// NewEncryptionKeyFromRaw creates a 32-byte key-based EncryptionKey matching
// Defuse\Crypto\Key.
func NewEncryptionKeyFromRaw(raw []byte) (EncryptionKey, error) {
	if len(raw) != defuseKeyByteSize {
		return EncryptionKey{}, fmt.Errorf("%w: raw encryption key must be %d bytes", ErrInvalidKey, defuseKeyByteSize)
	}
	return EncryptionKey{
		kind:     encryptionKeyRaw,
		raw:      bytes.Clone(raw),
		maxBytes: DefaultMaxEncryptedTokenBytes,
	}, nil
}

// GenerateDefuseKey generates a fresh random 32-byte Defuse encryption key.
//
// PHP equivalent: Defuse\Crypto\Key::createNewRandomKey.
func GenerateDefuseKey() (EncryptionKey, error) {
	raw := make([]byte, defuseKeyByteSize)
	if _, err := rand.Read(raw); err != nil {
		return EncryptionKey{}, fmt.Errorf("generate defuse key: %w", err)
	}
	return EncryptionKey{
		kind:     encryptionKeyRaw,
		raw:      raw,
		maxBytes: DefaultMaxEncryptedTokenBytes,
	}, nil
}

// ParseDefuseKey loads a Defuse ASCII-safe hex key string ("def00000..."),
// trimming trailing whitespace (CR, LF, NUL, TAB, SPACE) and verifying the
// 4-byte version header and 32-byte SHA-256 checksum in constant time.
//
// PHP equivalent: Defuse\Crypto\Key::loadFromAsciiSafeString.
func ParseDefuseKey(asciiSafe string) (EncryptionKey, error) {
	trimmed := strings.TrimRight(asciiSafe, " \t\n\r\x00")
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return EncryptionKey{}, fmt.Errorf("%w: invalid defuse key hex encoding", ErrInvalidKey)
	}
	expectedLen := defuseHeaderSize + defuseKeyByteSize + defuseChecksumSize
	if len(decoded) != expectedLen {
		return EncryptionKey{}, fmt.Errorf("%w: invalid defuse key length", ErrInvalidKey)
	}
	if subtle.ConstantTimeCompare(decoded[:defuseHeaderSize], defuseKeyVersion[:]) != 1 {
		return EncryptionKey{}, fmt.Errorf("%w: invalid defuse key header", ErrInvalidKey)
	}
	checked := decoded[:defuseHeaderSize+defuseKeyByteSize]
	sum := sha256.Sum256(checked)
	checksum := decoded[defuseHeaderSize+defuseKeyByteSize:]
	if subtle.ConstantTimeCompare(sum[:], checksum) != 1 {
		return EncryptionKey{}, fmt.Errorf("%w: defuse key checksum mismatch", ErrInvalidKey)
	}
	return EncryptionKey{
		kind:     encryptionKeyRaw,
		raw:      bytes.Clone(decoded[defuseHeaderSize : defuseHeaderSize+defuseKeyByteSize]),
		maxBytes: DefaultMaxEncryptedTokenBytes,
	}, nil
}

// SaveToASCIISafeString encodes a raw 32-byte EncryptionKey in Defuse's
// checksummed lowercase hex format ("def00000...").
//
// PHP equivalent: Defuse\Crypto\Key::saveToAsciiSafeString.
func (k EncryptionKey) SaveToASCIISafeString() (string, error) {
	if k.kind != encryptionKeyRaw || len(k.raw) != defuseKeyByteSize {
		return "", fmt.Errorf("%w: only raw Defuse keys can be serialized as ASCII-safe strings", ErrInvalidKey)
	}
	buf := make([]byte, 0, defuseHeaderSize+defuseKeyByteSize+defuseChecksumSize)
	buf = append(buf, defuseKeyVersion[:]...)
	buf = append(buf, k.raw...)
	sum := sha256.Sum256(buf)
	buf = append(buf, sum[:]...)
	return hex.EncodeToString(buf), nil
}

// IsZero reports whether the EncryptionKey is unset.
func (k EncryptionKey) IsZero() bool {
	return k.kind == encryptionKeyUnset
}

// WithMaxCiphertextBytes returns a copy with a custom maximum hex ciphertext byte limit.
func (k EncryptionKey) WithMaxCiphertextBytes(limit int) EncryptionKey {
	cp := k
	cp.raw = bytes.Clone(k.raw)
	if limit > 0 {
		cp.maxBytes = limit
	}
	return cp
}

// Encrypt encrypts plaintext into a hex-encoded Defuse v2.0 ciphertext.
func (k EncryptionKey) Encrypt(plaintext []byte) (string, error) {
	if k.IsZero() {
		return "", errors.New("encryption key is not set")
	}
	salt := make([]byte, defuseSaltByteSize)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	iv := make([]byte, defuseBlockByteSize)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("generate iv: %w", err)
	}
	return k.encryptWithNonce(plaintext, salt, iv)
}

func (k EncryptionKey) encryptWithNonce(plaintext, salt, iv []byte) (string, error) {
	ekey, akey, err := k.deriveKeys(salt)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(ekey)
	if err != nil {
		return "", err
	}
	ct := make([]byte, len(plaintext))
	cipher.NewCTR(block, iv).XORKeyStream(ct, plaintext)

	out := make([]byte, 0, defuseHeaderSize+len(salt)+len(iv)+len(ct)+defuseMACByteSize)
	out = append(out, defuseCurrentVersion[:]...)
	out = append(out, salt...)
	out = append(out, iv...)
	out = append(out, ct...)

	mac := hmac.New(sha256.New, akey)
	mac.Write(out)
	out = mac.Sum(out)

	return hex.EncodeToString(out), nil
}

// Decrypt authenticates and decrypts a hex-encoded Defuse v2.0 ciphertext.
func (k EncryptionKey) Decrypt(ciphertextHex string) ([]byte, error) {
	if k.IsZero() {
		return nil, errors.New("encryption key is not set")
	}
	limit := k.maxBytes
	if limit <= 0 {
		limit = DefaultMaxEncryptedTokenBytes
	}
	if len(ciphertextHex) > limit*2 {
		return nil, errors.New("ciphertext exceeds size limit")
	}
	if len(ciphertextHex)%2 != 0 {
		return nil, errors.New("ciphertext has invalid hex encoding")
	}
	raw, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return nil, errors.New("ciphertext has invalid hex encoding")
	}
	if len(raw) < defuseMinCiphertextBytes {
		return nil, errors.New("ciphertext is too short")
	}
	if !bytes.Equal(raw[:defuseHeaderSize], defuseCurrentVersion[:]) {
		return nil, errors.New("bad version header")
	}

	saltStart := defuseHeaderSize
	ivStart := saltStart + defuseSaltByteSize
	ctStart := ivStart + defuseBlockByteSize
	macStart := len(raw) - defuseMACByteSize

	salt := raw[saltStart:ivStart]
	iv := raw[ivStart:ctStart]
	ct := raw[ctStart:macStart]
	expectedMAC := raw[macStart:]

	ekey, akey, err := k.deriveKeys(salt)
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, akey)
	mac.Write(raw[:macStart])
	actualMAC := mac.Sum(nil)
	if !hmac.Equal(actualMAC, expectedMAC) {
		return nil, errors.New("integrity check failed")
	}

	block, err := aes.NewCipher(ekey)
	if err != nil {
		return nil, err
	}
	plaintext := make([]byte, len(ct))
	cipher.NewCTR(block, iv).XORKeyStream(plaintext, ct)
	return plaintext, nil
}

func (k EncryptionKey) deriveKeys(salt []byte) (ekey, akey []byte, err error) {
	var ikm []byte
	switch k.kind {
	case encryptionKeyRaw:
		ikm = k.raw
	case encryptionKeyPassword:
		prehash := sha256.Sum256([]byte(k.password))
		ikm, err = pbkdf2.Key(sha256.New, string(prehash[:]), salt, defusePBKDF2Iterations, defuseKeyByteSize)
		if err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, errors.New("encryption key is not set")
	}

	akey, err = hkdf.Key(sha256.New, ikm, salt, defuseAuthenticationInfo, defuseKeyByteSize)
	if err != nil {
		return nil, nil, err
	}
	ekey, err = hkdf.Key(sha256.New, ikm, salt, defuseEncryptionInfo, defuseKeyByteSize)
	if err != nil {
		return nil, nil, err
	}
	return ekey, akey, nil
}

// String returns a redacted representation so key material is never printed.
func (EncryptionKey) String() string { return redacted }

// GoString returns a redacted Go syntax representation.
func (EncryptionKey) GoString() string { return redacted }

// LogValue returns a redacted slog value.
func (EncryptionKey) LogValue() slog.Value { return slog.StringValue(redacted) }

// Format writes the redacted placeholder for fmt verbs.
func (EncryptionKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalText encodes the redacted placeholder.
func (EncryptionKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redacted placeholder as a JSON string.
func (EncryptionKey) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
