package oauth2server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"strings"
)

// KeyType identifies the asymmetric key algorithm held by a CryptKey.
type KeyType string

const (
	// KeyTypeRSA identifies an RSA asymmetric key.
	KeyTypeRSA KeyType = "RSA"
	// KeyTypeEC identifies an ECDSA asymmetric key.
	KeyTypeEC KeyType = "EC"
)

const fileURIPrefix = "file://"

// CryptKey holds a validated RSA or ECDSA public or private key and redacts all
// key material when formatted, logged, or marshaled.
//
// PHP equivalent: League\OAuth2\Server\CryptKey / CryptKeyInterface.
type CryptKey struct {
	keyPath    string
	keyType    KeyType
	privateKey crypto.PrivateKey
	publicKey  crypto.PublicKey
	permWarned bool
}

// CryptKeyOption configures CryptKey loading.
type CryptKeyOption func(*cryptKeyConfig)

type cryptKeyConfig struct {
	passphrase        string
	permissionsCheck  bool
	strictPermissions bool
	onPermWarning     func(path string, mode fs.FileMode)
}

// WithPassphrase supplies the decryption passphrase for an encrypted PEM private key.
func WithPassphrase(passphrase string) CryptKeyOption {
	return func(c *cryptKeyConfig) {
		c.passphrase = passphrase
	}
}

// WithKeyPermissionsCheck enables or disables Unix file permission checks when
// loading a key from disk (default true, matching PHP CryptKey's $keyPermissionsCheck).
func WithKeyPermissionsCheck(enabled bool) CryptKeyOption {
	return func(c *cryptKeyConfig) {
		c.permissionsCheck = enabled
	}
}

// WithStrictKeyPermissions causes NewCryptKey to return an error when a key file
// on Unix has permissions outside 0400, 0440, 0600, 0640, or 0660.
func WithStrictKeyPermissions(strict bool) CryptKeyOption {
	return func(c *cryptKeyConfig) {
		c.strictPermissions = strict
	}
}

// WithPermissionWarningHandler sets a callback invoked when a key file on Unix
// has overly permissive permissions (replacing PHP's trigger_error E_USER_NOTICE).
func WithPermissionWarningHandler(fn func(path string, mode fs.FileMode)) CryptKeyOption {
	return func(c *cryptKeyConfig) {
		c.onPermWarning = fn
	}
}

// NewCryptKey loads and validates an RSA or ECDSA key from inline PEM contents,
// a local filesystem path, or a file:// URI.
//
// PHP equivalent: new League\OAuth2\Server\CryptKey($keyPath, $passPhrase, $keyPermissionsCheck).
func NewCryptKey(pemOrPath string, opts ...CryptKeyOption) (*CryptKey, error) {
	cfg := cryptKeyConfig{
		permissionsCheck: true, strictPermissions: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if pemOrPath == "" {
		return nil, fmt.Errorf("%w: empty key input", ErrInvalidKey)
	}

	// First try inline PEM if it does not start with file://.
	if !strings.HasPrefix(pemOrPath, fileURIPrefix) {
		if key, err := parsePEMKey([]byte(pemOrPath), cfg.passphrase); err == nil {
			return key, nil
		}
	}

	// Otherwise treat as file path (with optional file:// prefix).
	fsPath := pemOrPath
	keyPath := pemOrPath
	if strings.HasPrefix(pemOrPath, fileURIPrefix) {
		fsPath = strings.TrimPrefix(pemOrPath, fileURIPrefix)
	} else {
		keyPath = fileURIPrefix + pemOrPath
	}

	info, err := os.Stat(fsPath)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("%w: invalid key supplied", ErrInvalidKey)
	}

	contents, err := os.ReadFile(fsPath)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to read key file", ErrInvalidKey)
	}

	key, err := parsePEMKey(contents, cfg.passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to parse key from file", ErrInvalidKey)
	}
	key.keyPath = keyPath

	if cfg.permissionsCheck && runtime.GOOS != "windows" {
		mode := info.Mode().Perm()
		if !isRecommendedKeyMode(mode) {
			key.permWarned = true
			if cfg.onPermWarning != nil {
				cfg.onPermWarning(keyPath, mode)
			}
			if cfg.strictPermissions && key.IsPrivate() {
				return nil, fmt.Errorf("%w: key file permissions %04o are too permissive (expected 0400, 0440, 0600, 0640, or 0660)", ErrInvalidKey, mode)
			}
		}
	}

	return key, nil
}

// CryptKeyFromPrivateKey wraps an already-parsed *rsa.PrivateKey or *ecdsa.PrivateKey.
func CryptKeyFromPrivateKey(key crypto.PrivateKey) (*CryptKey, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("%w: RSA key must be at least %d bits", ErrInvalidKey, MinRSABits)
		}
		return &CryptKey{
			keyType:    KeyTypeRSA,
			privateKey: k,
			publicKey:  &k.PublicKey,
		}, nil
	case *ecdsa.PrivateKey:
		if k == nil || !supportedECCurve(k.Curve) {
			return nil, fmt.Errorf("%w: unsupported EC curve", ErrInvalidKey)
		}
		return &CryptKey{
			keyType:    KeyTypeEC,
			privateKey: k,
			publicKey:  &k.PublicKey,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported private key type (expected RSA or ECDSA)", ErrInvalidKey)
	}
}

// CryptKeyFromPublicKey wraps an already-parsed *rsa.PublicKey or *ecdsa.PublicKey.
func CryptKeyFromPublicKey(key crypto.PublicKey) (*CryptKey, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < MinRSABits {
			return nil, fmt.Errorf("%w: RSA public key must be at least %d bits", ErrInvalidKey, MinRSABits)
		}
		return &CryptKey{
			keyType:   KeyTypeRSA,
			publicKey: k,
		}, nil
	case *ecdsa.PublicKey:
		if k == nil || !supportedECCurve(k.Curve) {
			return nil, fmt.Errorf("%w: unsupported EC curve", ErrInvalidKey)
		}
		return &CryptKey{
			keyType:   KeyTypeEC,
			publicKey: k,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported public key type (expected RSA or ECDSA)", ErrInvalidKey)
	}
}

func isRecommendedKeyMode(mode fs.FileMode) bool {
	switch mode {
	case 0o400, 0o440, 0o600, 0o640, 0o660:
		return true
	default:
		return false
	}
}

func supportedECCurve(c elliptic.Curve) bool {
	switch c {
	case elliptic.P256(), elliptic.P384(), elliptic.P521():
		return true
	default:
		return false
	}
}

func parsePEMKey(raw []byte, passphrase string) (*CryptKey, error) {
	// Normalize CRLF line endings (matching upstream private.key.crlf test).
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	block, _ := pem.Decode([]byte(normalized))
	if block == nil {
		return nil, errors.New("no PEM block found")
	}

	der := block.Bytes
	switch {
	case block.Type == "ENCRYPTED PRIVATE KEY":
		var err error
		der, err = decryptPKCS8PBES2(der, []byte(passphrase))
		if err != nil {
			return nil, err
		}
		priv, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPrivateKey(priv)

	case strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED"):
		var err error
		der, err = decryptLegacyPEMBlock(block, []byte(passphrase))
		if err != nil {
			return nil, err
		}
		return parseUnencryptedPrivateDER(block.Type, der)

	case strings.Contains(block.Type, "PRIVATE KEY"):
		return parseUnencryptedPrivateDER(block.Type, der)

	case block.Type == "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPublicKey(pub)

	case block.Type == "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPublicKey(pub)

	case block.Type == "CERTIFICATE":
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPublicKey(cert.PublicKey)

	default:
		return nil, errors.New("unsupported PEM block type")
	}
}

func parseUnencryptedPrivateDER(blockType string, der []byte) (*CryptKey, error) {
	switch blockType {
	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPrivateKey(priv)
	case "EC PRIVATE KEY":
		priv, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, err
		}
		return CryptKeyFromPrivateKey(priv)
	default:
		if priv, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			return CryptKeyFromPrivateKey(priv)
		}
		if priv, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return CryptKeyFromPrivateKey(priv)
		}
		if priv, err := x509.ParseECPrivateKey(der); err == nil {
			return CryptKeyFromPrivateKey(priv)
		}
		return nil, errors.New("failed to parse private key")
	}
}

// KeyPath returns the normalized file:// key path when loaded from disk, or ""
// when loaded from inline PEM or Go crypto keys.
//
// PHP equivalent: CryptKey::getKeyPath.
func (k *CryptKey) KeyPath() string {
	if k == nil {
		return ""
	}
	return k.keyPath
}

// KeyType returns KeyTypeRSA or KeyTypeEC.
func (k *CryptKey) KeyType() KeyType {
	if k == nil {
		return ""
	}
	return k.keyType
}

// IsPrivate reports whether this CryptKey contains private signing key material.
func (k *CryptKey) IsPrivate() bool {
	return k != nil && k.privateKey != nil
}

// IsPublic reports whether this CryptKey can verify signatures.
func (k *CryptKey) IsPublic() bool {
	return k != nil && k.publicKey != nil
}

// PermissionWarned reports whether Unix file permissions triggered a warning on load.
func (k *CryptKey) PermissionWarned() bool {
	return k != nil && k.permWarned
}

// PublicKey derives a verification-only CryptKey containing only the public key.
func (k *CryptKey) PublicKey() (*CryptKey, error) {
	if k == nil || k.publicKey == nil {
		return nil, fmt.Errorf("%w: no public key available", ErrInvalidKey)
	}
	return CryptKeyFromPublicKey(k.publicKey)
}

// DefaultAlgorithm returns the default JWT signing algorithm for this key's type and curve.
func (k *CryptKey) DefaultAlgorithm() Algorithm {
	if k == nil {
		return ""
	}
	switch pub := k.publicKey.(type) {
	case *rsa.PublicKey:
		return AlgRS256
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return AlgES256
		case elliptic.P384():
			return AlgES384
		case elliptic.P521():
			return AlgES512
		}
	}
	return ""
}

// String returns a redacted representation so key material is never printed.
func (CryptKey) String() string { return redacted }

// GoString returns a redacted Go syntax representation.
func (CryptKey) GoString() string { return redacted }

// LogValue returns a redacted slog value.
func (CryptKey) LogValue() slog.Value { return slog.StringValue(redacted) }

// Format writes the redacted placeholder for fmt verbs.
func (CryptKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalText encodes the redacted placeholder.
func (CryptKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON encodes the redacted placeholder as a JSON string.
func (CryptKey) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
