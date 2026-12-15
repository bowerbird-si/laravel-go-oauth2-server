package oauth2server

import (
	"crypto/subtle"
	"time"
)

// Version is the current package version.
const Version = "0.1.0"

const (
	// redacted is the placeholder written when key material or secrets are formatted.
	redacted = "[REDACTED]"

	// DefaultAccessTokenTTL matches league/oauth2-server's default PT1H TTL.
	DefaultAccessTokenTTL = time.Hour

	// DefaultRefreshTokenTTL matches league/oauth2-server's default P1M (30 days) TTL.
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour

	// DefaultMaxAccessTokenTTL is the default upper bound on issued access token lifetimes.
	DefaultMaxAccessTokenTTL = 30 * 24 * time.Hour

	// DefaultMaxRefreshTokenTTL is the default upper bound on issued refresh token lifetimes.
	DefaultMaxRefreshTokenTTL = 365 * 24 * time.Hour

	// DefaultMaxAuthCodeTTL is the default upper bound on issued authorization code lifetimes.
	DefaultMaxAuthCodeTTL = time.Hour

	// DefaultMaxDeviceCodeTTL is the default upper bound on issued device code lifetimes.
	DefaultMaxDeviceCodeTTL = time.Hour

	// DefaultMaxTokenBytes is the default maximum byte length accepted for compact JWTs.
	DefaultMaxTokenBytes = 16 * 1024

	// DefaultMaxEncryptedTokenBytes is the default maximum byte length accepted for encrypted tokens.
	DefaultMaxEncryptedTokenBytes = 16 * 1024

	// DefaultMaxFormBytes is the default maximum HTTP request body parsed by grants.
	DefaultMaxFormBytes = 64 * 1024

	// MinRSABits is the minimum RSA modulus size accepted for signing and verification keys.
	MinRSABits = 2048

	// DefaultDeviceRetryInterval is the default RFC 8628 polling interval in seconds.
	DefaultDeviceRetryInterval = 5
)

// Grant type identifiers matching league/oauth2-server 9.5.0.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypePassword          = "password"
	GrantTypeImplicit          = "implicit"
	GrantTypeDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
)

// Clock returns the current time. Tests inject a frozen clock for deterministic behaviour.
type Clock func() time.Time

func nowFrom(clock Clock) time.Time {
	if clock != nil {
		return clock()
	}
	return time.Now()
}

// ConstantTimeEqual compares two strings in constant time when their lengths match.
// Applications implementing ClientRepository.ValidateClient can use this to compare
// raw client secrets without timing leaks.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
