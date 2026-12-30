package laraveloauth2

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"go.laravel.com/config"
)

// Config holds the Laravel for Go OAuth 2.0 server settings. [New] reads
// OAUTH2_* environment variables first and then runs each configure callback.
type Config struct {
	// PrivateKey is inline PEM or a file path / file:// URI for the signing key
	// (OAUTH2_PRIVATE_KEY).
	PrivateKey string
	// PrivateKeyPassphrase decrypts an encrypted private key
	// (OAUTH2_PRIVATE_KEY_PASSPHRASE).
	PrivateKeyPassphrase string
	// PublicKey is inline PEM or a file path / file:// URI for verifying bearer
	// JWTs (OAUTH2_PUBLIC_KEY). When empty and PrivateKey is set, the public key
	// is derived from PrivateKey.
	PublicKey string
	// BasePath resolves relative key paths against the application root.
	BasePath string
	// KeyPermissionsCheck checks Unix permissions on key files (OAUTH2_KEY_PERMISSIONS_CHECK, default true).
	KeyPermissionsCheck bool
	// StrictKeyPermissions rejects overly permissive Unix key files instead of warning.
	StrictKeyPermissions bool

	// EncryptionKey is a Defuse ASCII-safe hex key ("def00000...") for auth codes
	// and refresh tokens (OAUTH2_ENCRYPTION_KEY).
	EncryptionKey string
	// EncryptionPassword derives a Defuse v2.0 key via PBKDF2-HMAC-SHA256 when
	// EncryptionKey is empty (OAUTH2_ENCRYPTION_PASSWORD).
	EncryptionPassword string
	// Cipher overrides EncryptionKey and EncryptionPassword with a custom Cipher.
	Cipher oauth2.Cipher

	// DefaultScope is the space-delimited default scope (OAUTH2_DEFAULT_SCOPE).
	DefaultScope string
	// AccessTokenTTL is the default lifetime for issued access tokens
	// (OAUTH2_ACCESS_TOKEN_TTL, default 1h).
	AccessTokenTTL time.Duration
	// RefreshTokenTTL is the lifetime for issued refresh tokens
	// (OAUTH2_REFRESH_TOKEN_TTL, default 720h / 30 days).
	RefreshTokenTTL time.Duration
	// AuthCodeTTL is the lifetime for issued authorization codes
	// (OAUTH2_AUTH_CODE_TTL, default 10m).
	AuthCodeTTL time.Duration
	// DeviceCodeTTL is the lifetime for issued device codes
	// (OAUTH2_DEVICE_CODE_TTL, default 10m).
	DeviceCodeTTL time.Duration
	// RevokeRefreshTokens rotates and revokes old refresh tokens on refresh
	// (OAUTH2_REVOKE_REFRESH_TOKENS, default true).
	RevokeRefreshTokens bool

	// Leeway is the clock skew tolerance for ResourceServer JWT verification
	// (OAUTH2_LEEWAY, default 0).
	Leeway time.Duration
	// RequireExpiration rejects bearer JWTs missing "exp" (OAUTH2_REQUIRE_EXPIRATION, default true).
	RequireExpiration bool
	// JWTAlgorithm pins the asymmetric JWS algorithm (OAUTH2_JWT_ALGORITHM, default RS256 for RSA / ES256 for P-256).
	JWTAlgorithm oauth2.Algorithm
	// JWTKeyID sets the protected kid header on issued JWTs (OAUTH2_JWT_KEY_ID).
	JWTKeyID string

	// AllowPlainPKCE opts into RFC 7636 "plain" PKCE on AuthCodeGrant
	// (OAUTH2_ALLOW_PLAIN_PKCE, default false; S256 enforced).
	AllowPlainPKCE bool
	// RequirePKCEForPublicClients requires PKCE on public clients
	// (OAUTH2_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS, default true).
	RequirePKCEForPublicClients bool

	// DeviceVerificationURI is the end-user verification URL for DeviceCodeGrant
	// (OAUTH2_DEVICE_VERIFICATION_URI).
	DeviceVerificationURI string
	// DeviceRetryInterval is the RFC 8628 polling interval in seconds
	// (OAUTH2_DEVICE_RETRY_INTERVAL, default 5).
	DeviceRetryInterval int
	// DeviceIncludeVerificationURIComplete includes verification_uri_complete.
	DeviceIncludeVerificationURIComplete bool
	// DeviceIntervalVisibility includes interval in device authorization responses.
	DeviceIntervalVisibility bool

	// Grant enablement flags.
	EnableAuthCode          bool
	EnableClientCredentials bool
	EnableRefreshToken      bool
	EnableDeviceCode        bool
	// EnablePassword enables the legacy Password grant (discouraged by RFC 9700).
	EnablePassword bool
	// EnableImplicit enables the legacy Implicit grant (discouraged by RFC 9700).
	EnableImplicit bool

	// Repositories (no ORM coupling; supply your storage implementations).
	Clients       oauth2.ClientRepository
	Scopes        oauth2.ScopeRepository
	AccessTokens  oauth2.AccessTokenRepository
	RefreshTokens oauth2.RefreshTokenRepository
	AuthCodes     oauth2.AuthCodeRepository
	Users         oauth2.UserRepository
	DeviceCodes   oauth2.DeviceCodeRepository

	// Optional overrides and hooks.
	ExtraGrants            []oauth2.Grant
	ResponseType           oauth2.ResponseType
	AuthorizationValidator oauth2.AuthorizationValidator
	Emitter                *oauth2.EventEmitter
	Clock                  oauth2.Clock
}

// DefaultConfig returns secure defaults for Laravel for Go OAuth 2.0 servers.
func DefaultConfig() Config {
	return Config{
		KeyPermissionsCheck: true, StrictKeyPermissions: true,
		AccessTokenTTL:              oauth2.DefaultAccessTokenTTL,
		RefreshTokenTTL:             oauth2.DefaultRefreshTokenTTL,
		AuthCodeTTL:                 10 * time.Minute,
		DeviceCodeTTL:               10 * time.Minute,
		RevokeRefreshTokens:         true,
		RequireExpiration:           true,
		AllowPlainPKCE:              false,
		RequirePKCEForPublicClients: true,
		DeviceRetryInterval:         oauth2.DefaultDeviceRetryInterval,
	}
}

func (c *Config) readFrom(env *config.Env) error {
	if env == nil {
		return nil
	}
	c.PrivateKey = env.String("OAUTH2_PRIVATE_KEY", c.PrivateKey)
	c.PrivateKeyPassphrase = env.String("OAUTH2_PRIVATE_KEY_PASSPHRASE", c.PrivateKeyPassphrase)
	c.PublicKey = env.String("OAUTH2_PUBLIC_KEY", c.PublicKey)
	c.KeyPermissionsCheck = env.Bool("OAUTH2_KEY_PERMISSIONS_CHECK", c.KeyPermissionsCheck)
	c.EncryptionKey = env.String("OAUTH2_ENCRYPTION_KEY", c.EncryptionKey)
	c.EncryptionPassword = env.String("OAUTH2_ENCRYPTION_PASSWORD", c.EncryptionPassword)
	c.DefaultScope = env.String("OAUTH2_DEFAULT_SCOPE", c.DefaultScope)
	var err error
	if c.AccessTokenTTL, err = envDuration(env, "OAUTH2_ACCESS_TOKEN_TTL", c.AccessTokenTTL); err != nil {
		return err
	}
	if c.RefreshTokenTTL, err = envDuration(env, "OAUTH2_REFRESH_TOKEN_TTL", c.RefreshTokenTTL); err != nil {
		return err
	}
	if c.AuthCodeTTL, err = envDuration(env, "OAUTH2_AUTH_CODE_TTL", c.AuthCodeTTL); err != nil {
		return err
	}
	if c.DeviceCodeTTL, err = envDuration(env, "OAUTH2_DEVICE_CODE_TTL", c.DeviceCodeTTL); err != nil {
		return err
	}
	c.RevokeRefreshTokens = env.Bool("OAUTH2_REVOKE_REFRESH_TOKENS", c.RevokeRefreshTokens)
	if c.Leeway, err = envDuration(env, "OAUTH2_LEEWAY", c.Leeway); err != nil {
		return err
	}
	c.RequireExpiration = env.Bool("OAUTH2_REQUIRE_EXPIRATION", c.RequireExpiration)
	if alg := strings.TrimSpace(env.String("OAUTH2_JWT_ALGORITHM", string(c.JWTAlgorithm))); alg != "" {
		c.JWTAlgorithm = oauth2.Algorithm(alg)
	}
	c.JWTKeyID = env.String("OAUTH2_JWT_KEY_ID", c.JWTKeyID)
	c.AllowPlainPKCE = env.Bool("OAUTH2_ALLOW_PLAIN_PKCE", c.AllowPlainPKCE)
	c.RequirePKCEForPublicClients = env.Bool("OAUTH2_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS", c.RequirePKCEForPublicClients)
	c.DeviceVerificationURI = env.String("OAUTH2_DEVICE_VERIFICATION_URI", c.DeviceVerificationURI)
	c.DeviceRetryInterval = env.Int("OAUTH2_DEVICE_RETRY_INTERVAL", c.DeviceRetryInterval)
	return nil
}

func envDuration(env *config.Env, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(env.String(key, ""))
	if raw == "" {
		return fallback, nil
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid duration for %s", oauth2.ErrInvalidConfig, key)
	}
	return d, nil
}

func (c Config) resolveKeyInput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "-----BEGIN ") {
		return raw
	}
	if strings.HasPrefix(trimmed, "file://") {
		p := strings.TrimPrefix(trimmed, "file://")
		if !filepath.IsAbs(p) && c.BasePath != "" {
			return "file://" + filepath.Join(c.BasePath, p)
		}
		return trimmed
	}
	if !filepath.IsAbs(trimmed) && c.BasePath != "" {
		return filepath.Join(c.BasePath, trimmed)
	}
	return trimmed
}

func (c Config) loadPrivateKey() (*oauth2.CryptKey, error) {
	if strings.TrimSpace(c.PrivateKey) == "" {
		return nil, nil
	}
	return oauth2.NewCryptKey(
		c.resolveKeyInput(c.PrivateKey),
		oauth2.WithPassphrase(c.PrivateKeyPassphrase),
		oauth2.WithKeyPermissionsCheck(c.KeyPermissionsCheck),
		oauth2.WithStrictKeyPermissions(c.StrictKeyPermissions),
	)
}

func (c Config) loadPublicKey(priv *oauth2.CryptKey) (*oauth2.CryptKey, error) {
	if strings.TrimSpace(c.PublicKey) != "" {
		return oauth2.NewCryptKey(
			c.resolveKeyInput(c.PublicKey),
			oauth2.WithKeyPermissionsCheck(c.KeyPermissionsCheck),
			oauth2.WithStrictKeyPermissions(c.StrictKeyPermissions),
		)
	}
	if priv != nil {
		return priv.PublicKey()
	}
	return nil, nil
}

func (c Config) loadCipher() (oauth2.Cipher, error) {
	if c.Cipher != nil {
		return c.Cipher, nil
	}
	if strings.TrimSpace(c.EncryptionKey) != "" {
		return oauth2.ParseDefuseKey(c.EncryptionKey)
	}
	if c.EncryptionPassword != "" {
		return oauth2.NewEncryptionKeyFromPassword(c.EncryptionPassword)
	}
	return nil, nil
}

// Validate checks TTL bounds, algorithm settings, and key/cipher configuration.
func (c Config) Validate() error {
	if c.AccessTokenTTL <= 0 {
		return fmt.Errorf("%w: access token TTL must be positive", oauth2.ErrInvalidConfig)
	}
	if c.RefreshTokenTTL <= 0 {
		return fmt.Errorf("%w: refresh token TTL must be positive", oauth2.ErrInvalidConfig)
	}
	if c.AuthCodeTTL <= 0 {
		return fmt.Errorf("%w: auth code TTL must be positive", oauth2.ErrInvalidConfig)
	}
	if c.DeviceCodeTTL <= 0 {
		return fmt.Errorf("%w: device code TTL must be positive", oauth2.ErrInvalidConfig)
	}
	if c.Leeway < 0 {
		return fmt.Errorf("%w: leeway must not be negative", oauth2.ErrInvalidConfig)
	}
	if c.JWTAlgorithm != "" && !c.JWTAlgorithm.Valid() {
		return fmt.Errorf("%w: unsupported JWT algorithm %q", oauth2.ErrInvalidConfig, c.JWTAlgorithm)
	}
	if c.EnableDeviceCode && strings.TrimSpace(c.DeviceVerificationURI) == "" {
		return errors.New("laraveloauth2: DeviceVerificationURI is required when EnableDeviceCode is true")
	}
	priv, err := c.loadPrivateKey()
	if err != nil {
		return err
	}
	if _, err := c.loadPublicKey(priv); err != nil {
		return err
	}
	if _, err := c.loadCipher(); err != nil {
		return err
	}
	return nil
}

// LogValue redacts all key material and secrets when Config is logged via slog.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("default_scope", c.DefaultScope),
		slog.Duration("access_token_ttl", c.AccessTokenTTL),
		slog.Duration("refresh_token_ttl", c.RefreshTokenTTL),
		slog.Bool("revoke_refresh_tokens", c.RevokeRefreshTokens),
		slog.Bool("allow_plain_pkce", c.AllowPlainPKCE),
		slog.Bool("require_pkce_for_public_clients", c.RequirePKCEForPublicClients),
		slog.String("private_key", "[REDACTED]"),
		slog.String("private_key_passphrase", "[REDACTED]"),
		slog.String("encryption_key", "[REDACTED]"),
		slog.String("encryption_password", "[REDACTED]"),
	)
}

// String omits credentials and application callbacks.
func (Config) String() string { return "Config([REDACTED])" }

// GoString returns the redacted representation.
func (c Config) GoString() string { return c.String() }

// Format redacts configuration for every format verb.
func (c Config) Format(s fmt.State, _ rune) { fmt.Fprint(s, c.String()) }

// MarshalJSON omits credentials.
func (Config) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
