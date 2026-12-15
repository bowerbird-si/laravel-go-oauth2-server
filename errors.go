package oauth2server

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
)

// Sentinel errors corresponding to league/oauth2-server's OAuthServerException
// error codes and UniqueTokenIdentifierConstraintViolationException.
var (
	// ErrUnsupportedGrantType corresponds to OAuthServerException::unsupportedGrantType (code 2).
	ErrUnsupportedGrantType = errors.New("unsupported_grant_type")
	// ErrInvalidRequest corresponds to OAuthServerException::invalidRequest (code 3).
	ErrInvalidRequest = errors.New("invalid_request")
	// ErrInvalidClient corresponds to OAuthServerException::invalidClient (code 4).
	ErrInvalidClient = errors.New("invalid_client")
	// ErrInvalidScope corresponds to OAuthServerException::invalidScope (code 5).
	ErrInvalidScope = errors.New("invalid_scope")
	// ErrInvalidCredentials corresponds to OAuthServerException::invalidCredentials (code 6).
	ErrInvalidCredentials = errors.New("invalid_credentials")
	// ErrServerError corresponds to OAuthServerException::serverError (code 7).
	ErrServerError = errors.New("server_error")
	// ErrInvalidRefreshToken corresponds to OAuthServerException::invalidRefreshToken (code 8).
	ErrInvalidRefreshToken = errors.New("invalid_refresh_token")
	// ErrAccessDenied corresponds to OAuthServerException::accessDenied (code 9).
	ErrAccessDenied = errors.New("access_denied")
	// ErrInvalidGrant corresponds to OAuthServerException::invalidGrant (code 10).
	ErrInvalidGrant = errors.New("invalid_grant")
	// ErrExpiredToken corresponds to OAuthServerException::expiredToken (code 11).
	ErrExpiredToken = errors.New("expired_token")
	// ErrAuthorizationPending corresponds to OAuthServerException::authorizationPending (code 12).
	ErrAuthorizationPending = errors.New("authorization_pending")
	// ErrSlowDown corresponds to OAuthServerException::slowDown (code 13).
	ErrSlowDown = errors.New("slow_down")
	// ErrUnauthorizedClient corresponds to OAuthServerException::unauthorizedClient (code 14).
	ErrUnauthorizedClient = errors.New("unauthorized_client")

	// ErrUniqueTokenIdentifier corresponds to UniqueTokenIdentifierConstraintViolationException.
	// Repositories return this error when a generated token identifier collides with an existing record.
	ErrUniqueTokenIdentifier = errors.New("unique token identifier constraint violation")

	// ErrInvalidKey is returned when a CryptKey or EncryptionKey cannot be parsed or validated.
	ErrInvalidKey = errors.New("invalid cryptographic key")

	// ErrInvalidConfig is returned when server or grant configuration is invalid.
	ErrInvalidConfig = errors.New("invalid oauth2 server configuration")
)

// ServerError represents an OAuth 2.0 protocol error response.
//
// PHP equivalent: League\OAuth2\Server\Exception\OAuthServerException.
type ServerError struct {
	Code           int
	ErrorType      string
	Message        string
	HTTPStatusCode int
	Hint           string
	RedirectURI    string
	UseFragment    bool

	authScheme string
	payload    map[string]string
	sentinel   error
	cause      error
}

// NewServerError constructs a ServerError matching OAuthServerException::__construct.
func NewServerError(message string, code int, errorType string, httpStatusCode int, hint string, redirectURI string, cause error) *ServerError {
	if httpStatusCode == 0 {
		httpStatusCode = http.StatusBadRequest
	}
	payload := map[string]string{
		"error":             errorType,
		"error_description": message,
	}
	if hint != "" {
		payload["hint"] = hint
	}
	return &ServerError{
		Code:           code,
		ErrorType:      errorType,
		Message:        message,
		HTTPStatusCode: httpStatusCode,
		Hint:           hint,
		RedirectURI:    redirectURI,
		payload:        payload,
		cause:          cause,
	}
}

func newServerErrorWithSentinel(sentinel error, message string, code int, errorType string, httpStatusCode int, hint string, hasHint bool, redirectURI string, cause error) *ServerError {
	payload := map[string]string{
		"error":             errorType,
		"error_description": message,
	}
	if hasHint {
		payload["hint"] = hint
	}
	return &ServerError{
		Code:           code,
		ErrorType:      errorType,
		Message:        message,
		HTTPStatusCode: httpStatusCode,
		Hint:           hint,
		RedirectURI:    redirectURI,
		payload:        payload,
		sentinel:       sentinel,
		cause:          cause,
	}
}

// Error implements the error interface.
func (e *ServerError) Error() string {
	if e == nil {
		return ""
	}
	if e.Hint != "" {
		return fmt.Sprintf("%s: %s (%s)", e.ErrorType, e.Message, e.Hint)
	}
	return fmt.Sprintf("%s: %s", e.ErrorType, e.Message)
}

// Is allows errors.Is matching against sentinel errors.
func (e *ServerError) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	if e.sentinel != nil && target == e.sentinel {
		return true
	}
	if e.ErrorType == "invalid_grant" && target == ErrInvalidGrant {
		return true
	}
	return false
}

// Unwrap returns the underlying cause error, if any.
func (e *ServerError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// Payload returns a copy of the OAuth error payload map.
//
// PHP equivalent: OAuthServerException::getPayload.
func (e *ServerError) Payload() map[string]string {
	if e == nil {
		return nil
	}
	return maps.Clone(e.payload)
}

// SetPayload replaces the OAuth error payload map.
//
// PHP equivalent: OAuthServerException::setPayload.
func (e *ServerError) SetPayload(payload map[string]string) {
	if e == nil {
		return
	}
	e.payload = maps.Clone(payload)
}

// HasRedirect reports whether this error carries a validated redirect URI.
//
// PHP equivalent: OAuthServerException::hasRedirect.
func (e *ServerError) HasRedirect() bool {
	return e != nil && e.RedirectURI != ""
}

// HTTPHeaders returns the HTTP headers that accompany the JSON error response.
//
// PHP equivalent: OAuthServerException::getHttpHeaders.
func (e *ServerError) HTTPHeaders() http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	if e != nil && e.ErrorType == "invalid_client" && e.authScheme != "" {
		h.Set("WWW-Authenticate", e.authScheme+` realm="OAuth"`)
	}
	return h
}

// WriteHTTPResponse writes the OAuth error as a 302 redirect (when a safe
// redirect URI is attached) or as a JSON error response.
//
// PHP equivalent: OAuthServerException::generateHttpResponse.
func (e *ServerError) WriteHTTPResponse(w http.ResponseWriter, useFragment bool) error {
	if e == nil {
		return nil
	}
	if e.UseFragment {
		useFragment = true
	}
	payload := e.Payload()

	if e.RedirectURI != "" {
		if !isSafeRedirectTarget(e.RedirectURI) {
			// Refuse open/unsafe redirects and fall back to JSON response.
			return e.writeJSON(w, payload)
		}
		target := e.RedirectURI
		if useFragment {
			if !strings.Contains(target, "#") {
				target += "#"
			} else {
				target += "&"
			}
		} else {
			if !strings.Contains(target, "?") {
				target += "?"
			} else {
				target += "&"
			}
		}
		target += encodeOrderedErrorParams(payload)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return nil
	}

	return e.writeJSON(w, payload)
}

func (e *ServerError) writeJSON(w http.ResponseWriter, payload map[string]string) error {
	headers := e.HTTPHeaders()
	for k, vals := range headers {
		for _, v := range vals {
			w.Header().Set(k, v)
		}
	}
	body, err := marshalOrderedErrorJSON(payload)
	if err != nil {
		body = []byte(`{"error":"server_error","error_description":"JSON encoding of payload failed"}`)
	}
	w.WriteHeader(e.HTTPStatusCode)
	_, writeErr := w.Write(body)
	return writeErr
}

func encodeOrderedErrorParams(payload map[string]string) string {
	// Preserve PHP's canonical key order (error, error_description, hint, then sorted extras).
	keys := orderedPayloadKeys(payload)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(payload[k]))
	}
	return strings.Join(parts, "&")
}

func marshalOrderedErrorJSON(payload map[string]string) ([]byte, error) {
	keys := orderedPayloadKeys(payload)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		vb, err := json.Marshal(payload[k])
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func orderedPayloadKeys(payload map[string]string) []string {
	canonical := []string{"error", "error_description", "hint"}
	seen := make(map[string]bool, len(payload))
	keys := make([]string, 0, len(payload))
	for _, k := range canonical {
		if _, ok := payload[k]; ok {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	var extra []string
	for k := range payload {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sortStrings(extra)
	return append(keys, extra...)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// escapeHTMLQuotes matches PHP's htmlspecialchars($s, ENT_QUOTES, 'UTF-8', false).
func escapeHTMLQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			if hasHTMLEntityAt(s, i) {
				b.WriteByte('&')
			} else {
				b.WriteString("&amp;")
			}
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#039;")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// hasHTMLEntityAt detects simple already-encoded entities so double_encode=false matches PHP.
func hasHTMLEntityAt(s string, idx int) bool {
	rest := s[idx+1:]
	semi := strings.IndexByte(rest, ';')
	if semi <= 0 || semi > 10 {
		return false
	}
	entity := rest[:semi]
	if entity[0] == '#' {
		if len(entity) < 2 {
			return false
		}
		if entity[1] == 'x' || entity[1] == 'X' {
			if len(entity) < 3 {
				return false
			}
			for i := 2; i < len(entity); i++ {
				c := entity[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					return false
				}
			}
			return true
		}
		for i := 1; i < len(entity); i++ {
			if entity[i] < '0' || entity[i] > '9' {
				return false
			}
		}
		return true
	}
	switch entity {
	case "amp", "lt", "gt", "quot", "apos":
		return true
	default:
		return false
	}
}

// UnsupportedGrantType constructs an unsupported_grant_type error.
//
// PHP equivalent: OAuthServerException::unsupportedGrantType.
func UnsupportedGrantType() *ServerError {
	return newServerErrorWithSentinel(
		ErrUnsupportedGrantType,
		"The authorization grant type is not supported by the authorization server.",
		2,
		"unsupported_grant_type",
		http.StatusBadRequest,
		"Check that all required parameters have been provided",
		true,
		"",
		nil,
	)
}

// InvalidRequest constructs an invalid_request error.
//
// PHP equivalent: OAuthServerException::invalidRequest.
func InvalidRequest(parameter, hint string, cause error) *ServerError {
	if hint == "" {
		hint = fmt.Sprintf("Check the `%s` parameter", parameter)
	}
	return newServerErrorWithSentinel(
		ErrInvalidRequest,
		"The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.",
		3,
		"invalid_request",
		http.StatusBadRequest,
		hint,
		true,
		"",
		cause,
	)
}

// InvalidClient constructs an invalid_client error and inspects req for an
// Authorization header to set WWW-Authenticate per RFC 6749 §5.2.
//
// PHP equivalent: OAuthServerException::invalidClient.
func InvalidClient(req *http.Request) *ServerError {
	err := newServerErrorWithSentinel(
		ErrInvalidClient,
		"Client authentication failed",
		4,
		"invalid_client",
		http.StatusUnauthorized,
		"",
		false,
		"",
		nil,
	)
	if req != nil {
		if authHeader := req.Header.Get("Authorization"); authHeader != "" {
			if strings.HasPrefix(authHeader, "Bearer") {
				err.authScheme = "Bearer"
			} else {
				err.authScheme = "Basic"
			}
		}
	}
	return err
}

// InvalidScope constructs an invalid_scope error.
//
// PHP equivalent: OAuthServerException::invalidScope.
func InvalidScope(scope, redirectURI string) *ServerError {
	var hint string
	if scope == "" {
		hint = "Specify a scope in the request or set a default scope"
	} else {
		hint = fmt.Sprintf("Check the `%s` scope", escapeHTMLQuotes(scope))
	}
	return newServerErrorWithSentinel(
		ErrInvalidScope,
		"The requested scope is invalid, unknown, or malformed",
		5,
		"invalid_scope",
		http.StatusBadRequest,
		hint,
		true,
		redirectURI,
		nil,
	)
}

// InvalidCredentials constructs an invalid_grant error for failed user credentials.
//
// PHP equivalent: OAuthServerException::invalidCredentials.
func InvalidCredentials() *ServerError {
	return newServerErrorWithSentinel(
		ErrInvalidCredentials,
		"The user credentials were incorrect.",
		6,
		"invalid_grant",
		http.StatusBadRequest,
		"",
		false,
		"",
		nil,
	)
}

// ServerFailure constructs a 500 server_error OAuth error.
//
// PHP equivalent: OAuthServerException::serverError.
func ServerFailure(hint string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrServerError,
		"The authorization server encountered an unexpected condition which prevented it from fulfilling the request: "+hint,
		7,
		"server_error",
		http.StatusInternalServerError,
		"",
		false,
		"",
		cause,
	)
}

// InvalidRefreshToken constructs an invalid_grant error for a bad refresh token.
//
// PHP equivalent: OAuthServerException::invalidRefreshToken.
func InvalidRefreshToken(hint string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrInvalidRefreshToken,
		"The refresh token is invalid.",
		8,
		"invalid_grant",
		http.StatusBadRequest,
		hint,
		hint != "",
		"",
		cause,
	)
}

// AccessDenied constructs an access_denied error.
//
// PHP equivalent: OAuthServerException::accessDenied.
func AccessDenied(hint, redirectURI string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrAccessDenied,
		"The resource owner or authorization server denied the request.",
		9,
		"access_denied",
		http.StatusUnauthorized,
		hint,
		hint != "",
		redirectURI,
		cause,
	)
}

// InvalidGrant constructs an invalid_grant error.
//
// PHP equivalent: OAuthServerException::invalidGrant.
func InvalidGrant(hint string) *ServerError {
	return newServerErrorWithSentinel(
		ErrInvalidGrant,
		"The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirection URI used in the authorization request, or was issued to another client.",
		10,
		"invalid_grant",
		http.StatusBadRequest,
		hint,
		true,
		"",
		nil,
	)
}

// ExpiredToken constructs an expired_token error for RFC 8628 device authorization.
//
// PHP equivalent: OAuthServerException::expiredToken.
func ExpiredToken(hint string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrExpiredToken,
		"The `device_code` has expired and the device authorization session has concluded.",
		11,
		"expired_token",
		http.StatusBadRequest,
		hint,
		hint != "",
		"",
		cause,
	)
}

// AuthorizationPending constructs an authorization_pending error for RFC 8628.
//
// PHP equivalent: OAuthServerException::authorizationPending.
func AuthorizationPending(hint string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrAuthorizationPending,
		"The authorization request is still pending as the end user hasn't yet completed the user interaction steps. The client SHOULD repeat the Access Token Request to the token endpoint",
		12,
		"authorization_pending",
		http.StatusBadRequest,
		hint,
		true,
		"",
		cause,
	)
}

// SlowDown constructs a slow_down error for RFC 8628 polling rate limits.
//
// PHP equivalent: OAuthServerException::slowDown.
func SlowDown(hint string, cause error) *ServerError {
	return newServerErrorWithSentinel(
		ErrSlowDown,
		"The authorization request is still pending and polling should continue, but the interval MUST be increased by 5 seconds for this and all subsequent requests.",
		13,
		"slow_down",
		http.StatusBadRequest,
		hint,
		true,
		"",
		cause,
	)
}

// UnauthorizedClient constructs an unauthorized_client error.
//
// PHP equivalent: OAuthServerException::unauthorizedClient.
func UnauthorizedClient(hint string) *ServerError {
	return newServerErrorWithSentinel(
		ErrUnauthorizedClient,
		"The authenticated client is not authorized to use this authorization grant type.",
		14,
		"unauthorized_client",
		http.StatusBadRequest,
		hint,
		hint != "",
		"",
		nil,
	)
}
