package oauth2server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// CodeChallengeVerifier verifies a PKCE code_verifier against a stored code_challenge.
//
// PHP equivalent: League\OAuth2\Server\CodeChallengeVerifiers\CodeChallengeVerifierInterface.
type CodeChallengeVerifier interface {
	Method() string
	VerifyCodeChallenge(codeVerifier, codeChallenge string) bool
}

// S256Verifier verifies RFC 7636 S256 PKCE challenges using SHA-256, unpadded
// base64url encoding, and constant-time comparison.
//
// PHP equivalent: League\OAuth2\Server\CodeChallengeVerifiers\S256Verifier.
type S256Verifier struct{}

// Method returns "S256".
func (S256Verifier) Method() string { return "S256" }

// VerifyCodeChallenge checks BASE64URL-ENCODE(SHA256(ASCII(codeVerifier))) == codeChallenge
// in constant time.
func (S256Verifier) VerifyCodeChallenge(codeVerifier, codeChallenge string) bool {
	if !ValidCodeVerifier(codeVerifier) || !ValidCodeChallenge(codeChallenge) {
		return false
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(codeChallenge)) == 1
}

// PlainVerifier verifies RFC 7636 plain PKCE challenges using constant-time comparison.
// S256 is strongly preferred; plain is disabled by default on AuthCodeGrant unless
// explicitly enabled via WithAllowPlainCodeChallenge(true).
//
// PHP equivalent: League\OAuth2\Server\CodeChallengeVerifiers\PlainVerifier.
type PlainVerifier struct{}

// Method returns "plain".
func (PlainVerifier) Method() string { return "plain" }

// VerifyCodeChallenge compares codeVerifier and codeChallenge in constant time.
func (PlainVerifier) VerifyCodeChallenge(codeVerifier, codeChallenge string) bool {
	if !ValidCodeVerifier(codeVerifier) || !ValidCodeChallenge(codeChallenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(codeVerifier), []byte(codeChallenge)) == 1
}

// ValidCodeVerifier reports whether verifier satisfies RFC 7636 §4.1:
// 43 to 128 characters from [A-Za-z0-9-._~].
func ValidCodeVerifier(verifier string) bool {
	return isValidRFC7636String(verifier)
}

// ValidCodeChallenge reports whether challenge satisfies RFC 7636 §4.2:
// 43 to 128 characters from [A-Za-z0-9-._~].
func ValidCodeChallenge(challenge string) bool {
	return isValidRFC7636String(challenge)
}

func isValidRFC7636String(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	return true
}
