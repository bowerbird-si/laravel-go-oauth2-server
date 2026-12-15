package oauth2server

import (
	"net/url"
	"slices"
	"strings"
)

// RedirectURIValidator validates a requested redirect_uri against a client's
// registered redirect URIs.
//
// PHP equivalent: League\OAuth2\Server\RedirectUriValidators\RedirectUriValidatorInterface.
type RedirectURIValidator interface {
	ValidateRedirectURI(redirectURI string) bool
}

// ExactRedirectURIValidator validates redirect URIs using exact string matching
// for non-loopback URIs and port-agnostic matching for RFC 8252 §7.3 loopback
// URIs (http://127.0.0.1[:port]/... and http://[::1][:port]/...).
//
// PHP equivalent: League\OAuth2\Server\RedirectUriValidators\RedirectUriValidator.
type ExactRedirectURIValidator struct {
	allowed []string
}

// NewRedirectURIValidator constructs a validator for allowedRedirectURIs.
func NewRedirectURIValidator(allowedRedirectURIs []string) *ExactRedirectURIValidator {
	return &ExactRedirectURIValidator{
		allowed: slices.Clone(allowedRedirectURIs),
	}
}

// ValidateRedirectURI reports whether redirectURI matches one of the client's
// registered redirect URIs. No prefix or loose matching is performed.
func (v *ExactRedirectURIValidator) ValidateRedirectURI(redirectURI string) bool {
	if v == nil || !isSafeRedirectTarget(redirectURI) {
		return false
	}
	// Reject fragments on authorization redirect URIs per RFC 6749 §3.1.2.
	if strings.ContainsRune(redirectURI, '#') {
		return false
	}
	if isLoopbackRedirectURI(redirectURI) {
		return v.matchLoopbackExcludingPort(redirectURI)
	}
	return v.matchExact(redirectURI)
}

func (v *ExactRedirectURIValidator) matchExact(redirectURI string) bool {
	for _, allowed := range v.allowed {
		if allowed == redirectURI {
			return true
		}
	}
	return false
}

func (v *ExactRedirectURIValidator) matchLoopbackExcludingPort(redirectURI string) bool {
	reqNorm, ok := normalizeLoopbackWithoutPort(redirectURI)
	if !ok {
		return false
	}
	for _, allowed := range v.allowed {
		if !isLoopbackRedirectURI(allowed) {
			continue
		}
		if allowedNorm, ok := normalizeLoopbackWithoutPort(allowed); ok && reqNorm == allowedNorm {
			return true
		}
	}
	return false
}

// isLoopbackRedirectURI checks RFC 8252 §7.3 loopback URIs:
//   - "http://127.0.0.1[:port]/{path}"
//   - "http://[::1][:port]/{path}"
//
// Scheme must be lowercase "http", host must be literally 127.0.0.1 or [::1],
// and userinfo/fragments are disallowed.
func isLoopbackRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return false
	}
	if !strings.HasPrefix(raw, "http://") {
		return false
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return false
	}
	// Verify literal host syntax (prevent alternate encodings or IPv6 brackets confusion).
	if host == "::1" && !strings.HasPrefix(u.Host, "[::1]") {
		return false
	}
	if port := u.Port(); port != "" {
		if !isValidNumericPort(port) {
			return false
		}
	}
	return true
}

func normalizeLoopbackWithoutPort(raw string) (string, bool) {
	if !isLoopbackRedirectURI(raw) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	host := u.Hostname()
	if host == "::1" {
		u.Host = "[::1]"
	} else {
		u.Host = host
	}
	return u.String(), true
}

func isValidNumericPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n >= 1 && n <= 65535
}

// isSafeRedirectTarget rejects empty URIs, control characters (including CR/LF
// header injection), relative URIs without a valid scheme, and dangerous schemes
// such as javascript:, data:, or vbscript:.
func isSafeRedirectTarget(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "javascript", "data", "vbscript", "blob", "file":
		return false
	}
	return true
}

// MakeRedirectURI appends query or fragment parameters to uri, preserving any
// existing delimiter, matching AbstractAuthorizeGrant::makeRedirectUri.
func MakeRedirectURI(uri string, params []kvParam, delimiter string) string {
	if delimiter == "" {
		delimiter = "?"
	}
	if len(params) == 0 {
		return uri
	}
	var encoded []string
	for _, p := range params {
		if !p.present {
			continue
		}
		encoded = append(encoded, url.QueryEscape(p.key)+"="+url.QueryEscape(p.value))
	}
	if len(encoded) == 0 {
		return uri
	}
	sep := delimiter
	if strings.Contains(uri, delimiter) {
		sep = "&"
	}
	return uri + sep + strings.Join(encoded, "&")
}

type kvParam struct {
	key     string
	value   string
	present bool
}
