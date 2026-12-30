package oauth2server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ServerOption configures an AuthorizationServer.
type ServerOption func(*AuthorizationServer) error

// WithResponseType sets a custom ResponseType for token responses (defaults to BearerTokenResponse).
func WithResponseType(rt ResponseType) ServerOption {
	return func(s *AuthorizationServer) error {
		if rt == nil {
			return fmt.Errorf("%w: response type must not be nil", ErrInvalidConfig)
		}
		s.responseType = rt.Clone()
		return nil
	}
}

// WithDefaultScope sets the space-delimited default scope used when a request omits scope.
func WithDefaultScope(scope string) ServerOption {
	return func(s *AuthorizationServer) error {
		s.defaultScope = scope
		return nil
	}
}

// WithRevokeRefreshTokens sets whether RefreshTokenGrant revokes used refresh tokens (default true).
func WithRevokeRefreshTokens(revoke bool) ServerOption {
	return func(s *AuthorizationServer) error {
		s.revokeRefreshTokens = revoke
		return nil
	}
}

// WithClock overrides the server clock for deterministic testing.
func WithClock(clock Clock) ServerOption {
	return func(s *AuthorizationServer) error {
		s.clock = clock
		return nil
	}
}

// WithEmitter supplies a custom EventEmitter for server lifecycle events.
func WithEmitter(emitter *EventEmitter) ServerOption {
	return func(s *AuthorizationServer) error {
		if emitter != nil {
			s.emitter = emitter
		}
		return nil
	}
}

// WithServerJWTAlgorithm pins the asymmetric JWS algorithm used for signed access tokens.
func WithServerJWTAlgorithm(alg Algorithm) ServerOption {
	return func(s *AuthorizationServer) error {
		if !alg.Valid() {
			return fmt.Errorf("%w: unsupported JWT algorithm %q", ErrInvalidConfig, alg)
		}
		s.jwtAlgorithm = alg
		return nil
	}
}

// WithServerJWTKeyID sets the protected kid header on issued JWT access tokens.
func WithServerJWTKeyID(kid string) ServerOption {
	return func(s *AuthorizationServer) error {
		s.jwtKeyID = kid
		return nil
	}
}

// WithMaxAccessTokenTTL sets the upper bound on access token lifetimes.
func WithMaxAccessTokenTTL(max time.Duration) ServerOption {
	return func(s *AuthorizationServer) error {
		if max <= 0 {
			return fmt.Errorf("%w: max access token TTL must be positive", ErrInvalidConfig)
		}
		s.maxAccessTokenTTL = max
		return nil
	}
}

// WithMaxRefreshTokenTTL sets the upper bound on refresh token lifetimes.
func WithMaxRefreshTokenTTL(max time.Duration) ServerOption {
	return func(s *AuthorizationServer) error {
		if max <= 0 {
			return fmt.Errorf("%w: max refresh token TTL must be positive", ErrInvalidConfig)
		}
		s.maxRefreshTokenTTL = max
		return nil
	}
}

// WithMaxAuthCodeTTL sets the upper bound on authorization code lifetimes.
func WithMaxAuthCodeTTL(max time.Duration) ServerOption {
	return func(s *AuthorizationServer) error {
		if max <= 0 {
			return fmt.Errorf("%w: max auth code TTL must be positive", ErrInvalidConfig)
		}
		s.maxAuthCodeTTL = max
		return nil
	}
}

// WithMaxDeviceCodeTTL sets the upper bound on device code lifetimes.
func WithMaxDeviceCodeTTL(max time.Duration) ServerOption {
	return func(s *AuthorizationServer) error {
		if max <= 0 {
			return fmt.Errorf("%w: max device code TTL must be positive", ErrInvalidConfig)
		}
		s.maxDeviceCodeTTL = max
		return nil
	}
}

// AuthorizationServer coordinates OAuth 2.0 grants, token issuance, events, and
// response generation.
//
// PHP equivalent: League\OAuth2\Server\AuthorizationServer.
type AuthorizationServer struct {
	mu                  sync.RWMutex
	clients             ClientRepository
	accessTokens        AccessTokenRepository
	scopes              ScopeRepository
	privateKey          *CryptKey
	cipher              Cipher
	responseType        ResponseType
	emitter             *EventEmitter
	defaultScope        string
	revokeRefreshTokens bool
	clock               Clock
	jwtAlgorithm        Algorithm
	jwtKeyID            string
	maxAccessTokenTTL   time.Duration
	maxRefreshTokenTTL  time.Duration
	maxAuthCodeTTL      time.Duration
	maxDeviceCodeTTL    time.Duration

	grantOrder []string
	grants     map[string]Grant
	grantTTLs  map[string]time.Duration
}

// NewAuthorizationServer constructs an AuthorizationServer.
//
// PHP equivalent: new League\OAuth2\Server\AuthorizationServer(...).
func NewAuthorizationServer(
	clients ClientRepository,
	accessTokens AccessTokenRepository,
	scopes ScopeRepository,
	privateKey *CryptKey,
	cipher Cipher,
	opts ...ServerOption,
) (*AuthorizationServer, error) {
	if clients == nil {
		return nil, fmt.Errorf("%w: client repository is required", ErrInvalidConfig)
	}
	if accessTokens == nil {
		return nil, fmt.Errorf("%w: access token repository is required", ErrInvalidConfig)
	}
	if scopes == nil {
		return nil, fmt.Errorf("%w: scope repository is required", ErrInvalidConfig)
	}
	if privateKey == nil || !privateKey.IsPrivate() {
		return nil, fmt.Errorf("%w: private CryptKey is required", ErrInvalidKey)
	}
	if cipher == nil {
		return nil, fmt.Errorf("%w: encryption key or cipher is required", ErrInvalidKey)
	}
	if ek, ok := cipher.(EncryptionKey); ok && ek.IsZero() {
		return nil, fmt.Errorf("%w: encryption key must not be zero", ErrInvalidKey)
	}

	s := &AuthorizationServer{
		clients:             clients,
		accessTokens:        accessTokens,
		scopes:              scopes,
		privateKey:          privateKey,
		cipher:              cipher,
		responseType:        NewBearerTokenResponse(),
		emitter:             NewEventEmitter(),
		revokeRefreshTokens: true,
		maxAccessTokenTTL:   DefaultMaxAccessTokenTTL,
		maxRefreshTokenTTL:  DefaultMaxRefreshTokenTTL,
		maxAuthCodeTTL:      DefaultMaxAuthCodeTTL,
		maxDeviceCodeTTL:    DefaultMaxDeviceCodeTTL,
		grants:              make(map[string]Grant),
		grantTTLs:           make(map[string]time.Duration),
	}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(s); err != nil {
				return nil, err
			}
		}
	}
	if s.jwtAlgorithm == "" {
		s.jwtAlgorithm = privateKey.DefaultAlgorithm()
	}
	if err := checkKeyMatchesAlgorithm(privateKey.publicKey, s.jwtAlgorithm); err != nil {
		return nil, err
	}
	return s, nil
}

// Emitter returns the server's EventEmitter.
func (s *AuthorizationServer) Emitter() *EventEmitter {
	return s.emitter
}

// SetDefaultScope updates the default scope applied to future enabled grants.
//
// PHP equivalent: AuthorizationServer::setDefaultScope.
func (s *AuthorizationServer) SetDefaultScope(scope string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.defaultScope = scope
}

// RevokeRefreshTokens configures whether future enabled grants revoke old refresh tokens.
//
// PHP equivalent: AuthorizationServer::revokeRefreshTokens.
func (s *AuthorizationServer) RevokeRefreshTokens(revoke bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokeRefreshTokens = revoke
}

// EnableGrantType registers a Grant with accessTokenTTL (defaults to 1 hour if 0).
//
// PHP equivalent: AuthorizationServer::enableGrantType.
func (s *AuthorizationServer) EnableGrantType(grant Grant, accessTokenTTL time.Duration) error {
	if grant == nil {
		return fmt.Errorf("%w: grant must not be nil", ErrInvalidConfig)
	}
	if accessTokenTTL == 0 {
		accessTokenTTL = DefaultAccessTokenTTL
	}
	if accessTokenTTL <= 0 || accessTokenTTL > s.maxAccessTokenTTL {
		return fmt.Errorf("%w: access token TTL %v out of allowed bounds (0, %v]", ErrInvalidConfig, accessTokenTTL, s.maxAccessTokenTTL)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var rt time.Duration
	switch g := grant.(type) {
	case *AuthCodeGrant:
		if g.authCodeTTL > s.maxAuthCodeTTL {
			return fmt.Errorf("%w: auth code TTL", ErrInvalidConfig)
		}
		rt = g.refreshTokenTTL
	case *DeviceCodeGrant:
		if g.deviceCodeTTL > s.maxDeviceCodeTTL {
			return fmt.Errorf("%w: device code TTL", ErrInvalidConfig)
		}
		rt = g.refreshTokenTTL
	case *PasswordGrant:
		rt = g.refreshTokenTTL
	case *RefreshTokenGrant:
		rt = g.refreshTokenTTL
	case *ImplicitGrant:
		if g.accessTokenTTL > s.maxAccessTokenTTL {
			return fmt.Errorf("%w: implicit TTL", ErrInvalidConfig)
		}
	}
	if rt > s.maxRefreshTokenTTL {
		return fmt.Errorf("%w: refresh TTL", ErrInvalidConfig)
	}
	grant.setServerDeps(grantDeps{
		clients:             s.clients,
		accessTokens:        s.accessTokens,
		scopes:              s.scopes,
		privateKey:          s.privateKey,
		cipher:              s.cipher,
		emitter:             s.emitter,
		defaultScope:        s.defaultScope,
		revokeRefreshTokens: s.revokeRefreshTokens,
		clock:               s.clock,
		jwtAlgorithm:        s.jwtAlgorithm,
		jwtKeyID:            s.jwtKeyID,
		maxAccessTokenTTL:   s.maxAccessTokenTTL,
		maxRefreshTokenTTL:  s.maxRefreshTokenTTL,
		maxAuthCodeTTL:      s.maxAuthCodeTTL,
		maxDeviceCodeTTL:    s.maxDeviceCodeTTL,
	})

	id := grant.Identifier()
	if _, exists := s.grants[id]; !exists {
		s.grantOrder = append(s.grantOrder, id)
	}
	s.grants[id] = grant
	s.grantTTLs[id] = accessTokenTTL
	return nil
}

// ValidateAuthorizationRequest validates an incoming authorization endpoint request.
//
// PHP equivalent: AuthorizationServer::validateAuthorizationRequest.
func (s *AuthorizationServer) ValidateAuthorizationRequest(r *http.Request) (*AuthorizationRequest, error) {
	if r == nil || r.URL == nil || !r.URL.Query().Has("response_type") {
		return nil, InvalidRequest("response_type", "", nil)
	}

	s.mu.RLock()
	grants := make([]Grant, 0, len(s.grantOrder))
	for _, id := range s.grantOrder {
		grants = append(grants, s.grants[id])
	}
	s.mu.RUnlock()

	for _, g := range grants {
		if g.CanRespondToAuthorizationRequest(r) {
			return g.ValidateAuthorizationRequest(r)
		}
	}
	return nil, UnsupportedGrantType()
}

// CompleteAuthorizationRequest finishes an approved or denied authorization
// request and writes the HTTP redirect response to w.
//
// PHP equivalent: AuthorizationServer::completeAuthorizationRequest.
func (s *AuthorizationServer) CompleteAuthorizationRequest(ctx context.Context, authReq *AuthorizationRequest, w http.ResponseWriter) error {
	if authReq == nil {
		return InvalidRequest("authorization_request", "Authorization request is nil", nil)
	}
	s.mu.RLock()
	grant, ok := s.grants[authReq.GrantTypeID]
	s.mu.RUnlock()
	if !ok {
		return UnsupportedGrantType()
	}
	resp, err := grant.CompleteAuthorizationRequest(ctx, authReq)
	if err != nil {
		return err
	}
	return resp.WriteHTTPResponse(w)
}

// RespondToAccessTokenRequest handles an incoming token endpoint request and
// writes the token response to w.
//
// PHP equivalent: AuthorizationServer::respondToAccessTokenRequest.
func (s *AuthorizationServer) RespondToAccessTokenRequest(r *http.Request, w http.ResponseWriter) error {
	if r != nil {
		media, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
		media = strings.ToLower(strings.TrimSpace(media))
		if media == "application/json" || strings.HasSuffix(media, "+json") {
			return InvalidRequest("body", "", nil)
		}
	}
	s.mu.RLock()
	type entry struct {
		grant Grant
		ttl   time.Duration
	}
	list := make([]entry, 0, len(s.grantOrder))
	for _, id := range s.grantOrder {
		list = append(list, entry{grant: s.grants[id], ttl: s.grantTTLs[id]})
	}
	s.mu.RUnlock()

	for _, e := range list {
		if !e.grant.CanRespondToAccessTokenRequest(r) {
			continue
		}
		rt := s.newResponseType()
		out, err := e.grant.RespondToAccessTokenRequest(r, rt, e.ttl)
		if err != nil {
			return err
		}
		return out.WriteHTTPResponse(w)
	}
	return UnsupportedGrantType()
}

// RespondToDeviceAuthorizationRequest handles an incoming RFC 8628 device
// authorization request and writes the JSON response to w.
//
// PHP equivalent: AuthorizationServer::respondToDeviceAuthorizationRequest.
func (s *AuthorizationServer) RespondToDeviceAuthorizationRequest(r *http.Request, w http.ResponseWriter) error {
	s.mu.RLock()
	grants := make([]Grant, 0, len(s.grantOrder))
	for _, id := range s.grantOrder {
		grants = append(grants, s.grants[id])
	}
	s.mu.RUnlock()

	for _, g := range grants {
		if g.CanRespondToDeviceAuthorizationRequest(r) {
			resp, err := g.RespondToDeviceAuthorizationRequest(r)
			if err != nil {
				return err
			}
			return resp.WriteHTTPResponse(w)
		}
	}
	return UnsupportedGrantType()
}

// CompleteDeviceAuthorizationRequest marks a device code as approved or denied by userID.
//
// PHP equivalent: AuthorizationServer::completeDeviceAuthorizationRequest.
func (s *AuthorizationServer) CompleteDeviceAuthorizationRequest(ctx context.Context, deviceCode, userID string, userApproved bool) error {
	s.mu.RLock()
	grant, ok := s.grants[GrantTypeDeviceCode]
	s.mu.RUnlock()
	if !ok {
		return UnsupportedGrantType()
	}
	return grant.CompleteDeviceAuthorizationRequest(ctx, deviceCode, userID, userApproved)
}

func (s *AuthorizationServer) newResponseType() ResponseType {
	rt := s.responseType.Clone()
	rt.SetPrivateKey(s.privateKey)
	rt.SetEncryptionKey(s.cipher)
	if ca, ok := rt.(clockAwareResponse); ok && s.clock != nil {
		ca.SetClock(s.clock)
	}
	return rt
}
