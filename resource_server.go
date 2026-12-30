package oauth2server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// AuthenticatedToken holds the verified OAuth 2.0 token attributes attached to
// an authenticated HTTP request (matching PHP's oauth_* PSR-7 request attributes).
type AuthenticatedToken struct {
	AccessTokenID string
	ClientID      string
	UserID        string
	Scopes        []string
	Claims        *AccessTokenClaims
}

// HasScope reports whether the authenticated token carries scope.
func (t *AuthenticatedToken) HasScope(scope string) bool {
	if t == nil {
		return false
	}
	return slices.Contains(t.Scopes, scope)
}

// HasAllScopes reports whether the authenticated token carries every scope in scopes.
func (t *AuthenticatedToken) HasAllScopes(scopes ...string) bool {
	if t == nil {
		return false
	}
	for _, s := range scopes {
		if !slices.Contains(t.Scopes, s) {
			return false
		}
	}
	return true
}

// HasAnyScope reports whether the authenticated token carries at least one scope in scopes.
func (t *AuthenticatedToken) HasAnyScope(scopes ...string) bool {
	if t == nil {
		return false
	}
	for _, s := range scopes {
		if slices.Contains(t.Scopes, s) {
			return true
		}
	}
	return false
}

type authenticatedTokenKey struct{}

// WithToken attaches an AuthenticatedToken to ctx.
func WithToken(ctx context.Context, token *AuthenticatedToken) context.Context {
	return context.WithValue(ctx, authenticatedTokenKey{}, token)
}

// TokenFromContext retrieves the AuthenticatedToken attached by ResourceServer.
func TokenFromContext(ctx context.Context) (*AuthenticatedToken, bool) {
	if ctx == nil {
		return nil, false
	}
	tok, ok := ctx.Value(authenticatedTokenKey{}).(*AuthenticatedToken)
	return tok, ok && tok != nil
}

// AuthorizationValidator validates an incoming request's authorization header
// and returns the enriched request and AuthenticatedToken.
//
// PHP equivalent: League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface.
type AuthorizationValidator interface {
	ValidateAuthorization(r *http.Request) (*http.Request, *AuthenticatedToken, error)
}

// BearerTokenValidatorOption configures a BearerTokenValidator.
type BearerTokenValidatorOption func(*BearerTokenValidator) error

// WithLeeway configures the clock-skew leeway for exp, nbf, and iat claims.
func WithLeeway(leeway time.Duration) BearerTokenValidatorOption {
	return func(v *BearerTokenValidator) error {
		if leeway < 0 {
			return fmt.Errorf("%w: leeway must not be negative", ErrInvalidConfig)
		}
		v.leeway = leeway
		return nil
	}
}

// WithValidatorClock overrides the clock used by BearerTokenValidator.
func WithValidatorClock(clock Clock) BearerTokenValidatorOption {
	return func(v *BearerTokenValidator) error {
		v.clock = clock
		return nil
	}
}

// WithValidatorAlgorithm pins the asymmetric JWT algorithm accepted by BearerTokenValidator.
func WithValidatorAlgorithm(alg Algorithm) BearerTokenValidatorOption {
	return func(v *BearerTokenValidator) error {
		if !alg.Valid() {
			return fmt.Errorf("%w: unsupported JWT algorithm %q", ErrInvalidConfig, alg)
		}
		v.algorithm = alg
		return nil
	}
}

// WithValidatorMaxTokenBytes limits the maximum compact JWT byte length accepted.
func WithValidatorMaxTokenBytes(limit int) BearerTokenValidatorOption {
	return func(v *BearerTokenValidator) error {
		if limit <= 0 {
			return fmt.Errorf("%w: max token bytes must be positive", ErrInvalidConfig)
		}
		v.maxTokenBytes = limit
		return nil
	}
}

// WithRequireExpiration controls whether BearerTokenValidator rejects tokens missing "exp".
// Defaults to true. Set false for compatibility with PHP tokens without
// an expiration claim.
func WithRequireExpiration(required bool) BearerTokenValidatorOption {
	return func(v *BearerTokenValidator) error {
		v.requireExpiration = required
		return nil
	}
}

// BearerTokenValidator validates JWT Bearer tokens signed by the AuthorizationServer.
//
// PHP equivalent: League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator.
type BearerTokenValidator struct {
	accessTokens      AccessTokenRepository
	publicKey         *CryptKey
	algorithm         Algorithm
	leeway            time.Duration
	clock             Clock
	maxTokenBytes     int
	requireExpiration bool
}

// NewBearerTokenValidator creates a BearerTokenValidator.
//
// PHP equivalent: new League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator($repo, $leeway).
func NewBearerTokenValidator(accessTokens AccessTokenRepository, opts ...BearerTokenValidatorOption) (*BearerTokenValidator, error) {
	if accessTokens == nil {
		return nil, fmt.Errorf("%w: access token repository is required", ErrInvalidConfig)
	}
	v := &BearerTokenValidator{
		requireExpiration: true,
		accessTokens:      accessTokens,
		maxTokenBytes:     DefaultMaxTokenBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(v); err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

// SetPublicKey configures the public CryptKey used to verify bearer JWT signatures.
func (v *BearerTokenValidator) SetPublicKey(key *CryptKey) error {
	if key == nil || !key.IsPublic() {
		return fmt.Errorf("%w: public key is required", ErrInvalidKey)
	}
	if v.algorithm != "" {
		if err := checkKeyMatchesAlgorithm(key.publicKey, v.algorithm); err != nil {
			return err
		}
	}
	v.publicKey = key
	return nil
}

// ValidateAuthorization extracts, verifies, and checks revocation of the Bearer
// JWT in r's Authorization header, returning a shallow-cloned request with the
// AuthenticatedToken stored in its context.
func (v *BearerTokenValidator) ValidateAuthorization(r *http.Request) (*http.Request, *AuthenticatedToken, error) {
	if r == nil {
		return nil, nil, AccessDenied(`Missing "Authorization" header`, "", nil)
	}
	headers := r.Header.Values("Authorization")
	if len(headers) == 0 {
		return nil, nil, AccessDenied(`Missing "Authorization" header`, "", nil)
	}

	rawJWT, ok := extractBearerToken(headers[0])
	if !ok || rawJWT == "" {
		return nil, nil, AccessDenied(`Missing "Bearer" token`, "", nil)
	}

	if v.publicKey == nil {
		return nil, nil, ServerFailure("Public key is not configured", ErrInvalidKey)
	}

	alg := v.algorithm
	if alg == "" {
		alg = v.publicKey.DefaultAlgorithm()
	}

	claims, err := VerifyAccessToken(
		rawJWT,
		v.publicKey,
		WithVerifyAlgorithm(alg),
		WithVerifyClock(v.clock),
		WithVerifyLeeway(v.leeway),
		WithVerifyMaxBytes(v.maxTokenBytes),
		WithVerifyRequireExpiration(v.requireExpiration),
	)
	if err != nil {
		return nil, nil, AccessDenied("Access token could not be verified", "", err)
	}

	revoked, err := v.accessTokens.IsAccessTokenRevoked(r.Context(), claims.TokenID)
	if err != nil {
		return nil, nil, ServerFailure("Failed to check access token revocation", err)
	}
	if revoked {
		return nil, nil, AccessDenied("Access token has been revoked", "", nil)
	}

	authTok := &AuthenticatedToken{
		AccessTokenID: claims.TokenID,
		ClientID:      claims.ClientID,
		UserID:        claims.Subject,
		Scopes:        slices.Clone(claims.Scopes),
		Claims:        claims,
	}
	return r.WithContext(WithToken(r.Context(), authTok)), authTok, nil
}

// extractBearerToken extracts the token after a case-insensitive "Bearer " prefix,
// matching PHP's BearerTokenValidator while rejecting non-Bearer schemes.
func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 {
		return "", false
	}
	if !strings.EqualFold(trimmed[:6], "Bearer") {
		return "", false
	}
	if trimmed[6] != ' ' && trimmed[6] != '\t' {
		return "", false
	}
	token := strings.TrimSpace(trimmed[7:])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// ResourceServerOption configures a ResourceServer.
type ResourceServerOption func(*ResourceServer) error

// WithAuthorizationValidator installs a custom AuthorizationValidator on ResourceServer.
func WithAuthorizationValidator(validator AuthorizationValidator) ResourceServerOption {
	return func(s *ResourceServer) error {
		if validator == nil {
			return fmt.Errorf("%w: authorization validator must not be nil", ErrInvalidConfig)
		}
		s.validator = validator
		return nil
	}
}

// WithResourceLeeway configures JWT clock-skew leeway on the default BearerTokenValidator.
func WithResourceLeeway(leeway time.Duration) ResourceServerOption {
	return func(s *ResourceServer) error {
		s.validatorOpts = append(s.validatorOpts, WithLeeway(leeway))
		return nil
	}
}

// WithResourceClock overrides the clock on the default BearerTokenValidator.
func WithResourceClock(clock Clock) ResourceServerOption {
	return func(s *ResourceServer) error {
		s.validatorOpts = append(s.validatorOpts, WithValidatorClock(clock))
		return nil
	}
}

// WithResourceAlgorithm pins the JWT algorithm on the default BearerTokenValidator.
func WithResourceAlgorithm(alg Algorithm) ResourceServerOption {
	return func(s *ResourceServer) error {
		s.validatorOpts = append(s.validatorOpts, WithValidatorAlgorithm(alg))
		return nil
	}
}

// WithResourceRequireExpiration enforces presence of the "exp" claim on the default BearerTokenValidator.
func WithResourceRequireExpiration(required bool) ResourceServerOption {
	return func(s *ResourceServer) error {
		s.validatorOpts = append(s.validatorOpts, WithRequireExpiration(required))
		return nil
	}
}

// ResourceServer validates OAuth 2.0 bearer tokens on incoming API requests.
//
// PHP equivalent: League\OAuth2\Server\ResourceServer.
type ResourceServer struct {
	accessTokens  AccessTokenRepository
	publicKey     *CryptKey
	validator     AuthorizationValidator
	validatorOpts []BearerTokenValidatorOption
}

// NewResourceServer creates a ResourceServer verifying tokens with publicKey.
//
// PHP equivalent: new League\OAuth2\Server\ResourceServer($accessTokenRepository, $publicKey, $validator).
func NewResourceServer(accessTokens AccessTokenRepository, publicKey *CryptKey, opts ...ResourceServerOption) (*ResourceServer, error) {
	if accessTokens == nil {
		return nil, fmt.Errorf("%w: access token repository is required", ErrInvalidConfig)
	}
	if publicKey == nil || !publicKey.IsPublic() {
		return nil, fmt.Errorf("%w: public CryptKey is required", ErrInvalidKey)
	}
	s := &ResourceServer{
		accessTokens: accessTokens,
		publicKey:    publicKey,
	}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(s); err != nil {
				return nil, err
			}
		}
	}
	if s.validator == nil {
		bv, err := NewBearerTokenValidator(accessTokens, s.validatorOpts...)
		if err != nil {
			return nil, err
		}
		if err := bv.SetPublicKey(publicKey); err != nil {
			return nil, err
		}
		s.validator = bv
	} else if bv, ok := s.validator.(*BearerTokenValidator); ok {
		if err := bv.SetPublicKey(publicKey); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// ValidateAuthenticatedRequest validates the bearer token on r and returns the
// request enriched with AuthenticatedToken in its context.
//
// PHP equivalent: ResourceServer::validateAuthenticatedRequest.
func (s *ResourceServer) ValidateAuthenticatedRequest(r *http.Request) (*http.Request, *AuthenticatedToken, error) {
	return s.validator.ValidateAuthorization(r)
}

// IsClientToken reports subject equality. Keep user and client IDs disjoint.
func (t *AuthenticatedToken) IsClientToken() bool {
	return t != nil && t.ClientID != "" && t.ClientID == t.UserID
}
