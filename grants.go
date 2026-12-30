package oauth2server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const maxRandomTokenGenerationAttempts = 10

// AuthorizationRequest holds the validated state of an in-progress OAuth 2.0
// authorization request between validation and user approval.
//
// PHP equivalent: League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface.
type AuthorizationRequest struct {
	GrantTypeID           string
	Client                Client
	User                  User
	Scopes                []Scope
	AuthorizationApproved bool
	RedirectURI           string
	RedirectURIPresent    bool
	State                 string
	StatePresent          bool
	CodeChallenge         string
	CodeChallengeMethod   string
}

// Grant defines an OAuth 2.0 grant type managed by AuthorizationServer.
//
// PHP equivalent: League\OAuth2\Server\Grant\GrantTypeInterface.
type Grant interface {
	Identifier() string
	CanRespondToAuthorizationRequest(r *http.Request) bool
	ValidateAuthorizationRequest(r *http.Request) (*AuthorizationRequest, error)
	CompleteAuthorizationRequest(ctx context.Context, authReq *AuthorizationRequest) (ResponseType, error)
	CanRespondToAccessTokenRequest(r *http.Request) bool
	RespondToAccessTokenRequest(r *http.Request, responseType ResponseType, accessTokenTTL time.Duration) (ResponseType, error)
	CanRespondToDeviceAuthorizationRequest(r *http.Request) bool
	RespondToDeviceAuthorizationRequest(r *http.Request) (*DeviceCodeResponse, error)
	CompleteDeviceAuthorizationRequest(ctx context.Context, deviceCode, userID string, userApproved bool) error

	setServerDeps(deps grantDeps)
}

type grantDeps struct {
	clients             ClientRepository
	accessTokens        AccessTokenRepository
	scopes              ScopeRepository
	privateKey          *CryptKey
	cipher              Cipher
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
}

type baseGrant struct {
	deps            grantDeps
	refreshTokens   RefreshTokenRepository
	authCodes       AuthCodeRepository
	users           UserRepository
	refreshTokenTTL time.Duration
}

func (g *baseGrant) setServerDeps(deps grantDeps) {
	g.deps = deps
}

func (g *baseGrant) now() time.Time {
	return nowFrom(g.deps.clock)
}

func (g *baseGrant) emit(ev Event) {
	if g.deps.emitter != nil {
		g.deps.emitter.Emit(ev)
	}
}

// SetRefreshTokenTTL configures the lifetime of issued refresh tokens.
func (g *baseGrant) SetRefreshTokenTTL(ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("%w: refresh token TTL must be positive", ErrInvalidConfig)
	}
	g.refreshTokenTTL = ttl
	return nil
}

func (g *baseGrant) effectiveRefreshTokenTTL() (time.Duration, error) {
	ttl := g.refreshTokenTTL
	if ttl == 0 {
		ttl = DefaultRefreshTokenTTL
	}
	maxTTL := g.deps.maxRefreshTokenTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxRefreshTokenTTL
	}
	if ttl <= 0 || ttl > maxTTL {
		return 0, fmt.Errorf("%w: refresh token TTL %v out of allowed bounds (0, %v]", ErrInvalidConfig, ttl, maxTTL)
	}
	return ttl, nil
}

func (g *baseGrant) validateAccessTokenTTL(ttl time.Duration) error {
	maxTTL := g.deps.maxAccessTokenTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxAccessTokenTTL
	}
	if ttl <= 0 || ttl > maxTTL {
		return fmt.Errorf("%w: access token TTL %v out of allowed bounds (0, %v]", ErrInvalidConfig, ttl, maxTTL)
	}
	return nil
}

// CanRespondToAuthorizationRequest defaults to false for non-authorization grants.
func (*baseGrant) CanRespondToAuthorizationRequest(*http.Request) bool { return false }

// ValidateAuthorizationRequest returns an error for grants that do not support authorization requests.
func (*baseGrant) ValidateAuthorizationRequest(*http.Request) (*AuthorizationRequest, error) {
	return nil, errors.New("this grant cannot validate an authorization request")
}

// CompleteAuthorizationRequest returns an error for grants that do not support authorization requests.
func (*baseGrant) CompleteAuthorizationRequest(context.Context, *AuthorizationRequest) (ResponseType, error) {
	return nil, errors.New("this grant cannot complete an authorization request")
}

// CanRespondToDeviceAuthorizationRequest defaults to false.
func (*baseGrant) CanRespondToDeviceAuthorizationRequest(*http.Request) bool { return false }

// RespondToDeviceAuthorizationRequest returns an error for grants that do not support device authorization.
func (*baseGrant) RespondToDeviceAuthorizationRequest(*http.Request) (*DeviceCodeResponse, error) {
	return nil, errors.New("this grant cannot validate a device authorization request")
}

// CompleteDeviceAuthorizationRequest returns an error for grants that do not support device authorization.
func (*baseGrant) CompleteDeviceAuthorizationRequest(context.Context, string, string, bool) error {
	return errors.New("this grant cannot complete a device authorization request")
}

func (g *baseGrant) canRespondToGrantType(r *http.Request, grantID string) bool {
	params, err := parseFormValues(r)
	if err != nil {
		return false
	}
	vals, ok := params["grant_type"]
	return ok && len(vals) == 1 && vals[0] == grantID
}

// validateClient authenticates the client from form body or HTTP Basic auth.
func (g *baseGrant) validateClient(r *http.Request, grantID string) (Client, error) {
	clientID, clientSecret, err := getClientCredentials(r)
	if err != nil {
		return nil, err
	}
	client, err := g.getClientOrFail(r, clientID, grantID)
	if err != nil {
		return nil, err
	}
	if client.IsConfidential() {
		if clientSecret == "" {
			return nil, InvalidRequest("client_secret", "", nil)
		}
		ok, err := g.deps.clients.ValidateClient(r.Context(), clientID, clientSecret, grantID)
		if err != nil {
			return nil, ServerFailure("Failed to validate client credentials", err)
		}
		if !ok {
			g.emit(NewRequestEvent(EventClientAuthenticationFailed, r))
			return nil, InvalidClient(r)
		}
	}
	return client, nil
}

func (g *baseGrant) getClientOrFail(r *http.Request, clientID, grantID string) (Client, error) {
	client, err := g.deps.clients.GetClient(r.Context(), clientID)
	if err != nil {
		return nil, ServerFailure("Failed to retrieve client", err)
	}
	if client == nil {
		g.emit(NewRequestEvent(EventClientAuthenticationFailed, r))
		return nil, InvalidClient(r)
	}
	if !client.SupportsGrantType(grantID) {
		return nil, UnauthorizedClient("")
	}
	return client, nil
}

func (g *baseGrant) validateRedirectURI(r *http.Request, redirectURI string, client Client) error {
	validator := NewRedirectURIValidator(client.RedirectURIs())
	if !validator.ValidateRedirectURI(redirectURI) {
		g.emit(NewRequestEvent(EventClientAuthenticationFailed, r))
		return InvalidClient(r)
	}
	return nil
}

func (g *baseGrant) defaultClientRedirectURI(r *http.Request, client Client) (string, error) {
	uris := client.RedirectURIs()
	if len(uris) != 1 || uris[0] == "" || !isSafeRedirectTarget(uris[0]) || strings.ContainsRune(uris[0], '#') {
		g.emit(NewRequestEvent(EventClientAuthenticationFailed, r))
		return "", InvalidClient(r)
	}
	return uris[0], nil
}

// validateScopes validates every requested scope identifier against ScopeRepository.
func (g *baseGrant) validateScopes(ctx context.Context, rawScopes []string, redirectURI string) ([]Scope, error) {
	valid := make([]Scope, 0, len(rawScopes))
	for _, id := range rawScopes {
		if !isValidScopeIdentifier(id) {
			return nil, InvalidScope(id, redirectURI)
		}
		scope, err := g.deps.scopes.GetScope(ctx, id)
		if err != nil {
			return nil, ServerFailure("Failed to look up scope", err)
		}
		if scope == nil {
			return nil, InvalidScope(id, redirectURI)
		}
		valid = append(valid, scope)
	}
	return valid, nil
}

// isValidScopeIdentifier enforces RFC 6749 §3.3 NQCHAR: %x21 / %x23-5B / %x5D-7E.
func isValidScopeIdentifier(scope string) bool {
	if scope == "" {
		return false
	}
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		if c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E) {
			continue
		}
		return false
	}
	return true
}

func splitScopes(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, " ")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (g *baseGrant) issueAccessToken(ctx context.Context, ttl time.Duration, client Client, userID string, scopes []Scope) (AccessToken, error) {
	if err := g.validateAccessTokenTTL(ttl); err != nil {
		return nil, ServerFailure("Invalid access token TTL", err)
	}
	token, err := g.deps.accessTokens.NewAccessToken(ctx, client, scopes, userID)
	if err != nil {
		return nil, ServerFailure("Failed to create access token", err)
	}
	if token == nil {
		return nil, ServerFailure("Access token repository returned nil token", nil)
	}
	token.SetExpiry(g.now().Add(ttl))
	token.SetPrivateKey(g.deps.privateKey)
	if entity, ok := token.(*AccessTokenEntity); ok {
		if g.deps.jwtAlgorithm != "" {
			entity.SetJWTAlgorithm(g.deps.jwtAlgorithm)
		}
		if g.deps.jwtKeyID != "" {
			entity.SetJWTKeyID(g.deps.jwtKeyID)
		}
		if g.deps.clock != nil {
			entity.SetClock(g.deps.clock)
		}
	}

	for attempt := 0; attempt < maxRandomTokenGenerationAttempts; attempt++ {
		id, err := generateUniqueIdentifier(40)
		if err != nil {
			return nil, err
		}
		token.SetIdentifier(id)
		err = g.deps.accessTokens.PersistNewAccessToken(ctx, token)
		if err == nil {
			return token, nil
		}
		if !errors.Is(err, ErrUniqueTokenIdentifier) {
			return nil, ServerFailure("Failed to persist access token", err)
		}
	}
	return nil, ErrUniqueTokenIdentifier
}

func (g *baseGrant) issueAuthCode(ctx context.Context, ttl time.Duration, client Client, userID, redirectURI string, hasRedirectURI bool, scopes []Scope) (AuthCode, error) {
	maxTTL := g.deps.maxAuthCodeTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxAuthCodeTTL
	}
	if ttl <= 0 || ttl > maxTTL {
		return nil, ServerFailure("Invalid authorization code TTL", ErrInvalidConfig)
	}
	code, err := g.authCodes.NewAuthCode(ctx)
	if err != nil {
		return nil, ServerFailure("Failed to create authorization code", err)
	}
	if code == nil {
		return nil, ServerFailure("Auth code repository returned nil code", nil)
	}
	code.SetExpiry(g.now().Add(ttl))
	code.SetClient(client)
	code.SetUserIdentifier(userID)
	if hasRedirectURI {
		code.SetRedirectURI(redirectURI)
	}
	for _, s := range scopes {
		code.AddScope(s)
	}

	for attempt := 0; attempt < maxRandomTokenGenerationAttempts; attempt++ {
		id, err := generateUniqueIdentifier(40)
		if err != nil {
			return nil, err
		}
		code.SetIdentifier(id)
		err = g.authCodes.PersistNewAuthCode(ctx, code)
		if err == nil {
			return code, nil
		}
		if !errors.Is(err, ErrUniqueTokenIdentifier) {
			return nil, ServerFailure("Failed to persist authorization code", err)
		}
	}
	return nil, ErrUniqueTokenIdentifier
}

func (g *baseGrant) issueRefreshToken(ctx context.Context, accessToken AccessToken) (RefreshToken, error) {
	if g.refreshTokens == nil || !accessToken.Client().SupportsGrantType(GrantTypeRefreshToken) {
		return nil, nil
	}
	ttl, err := g.effectiveRefreshTokenTTL()
	if err != nil {
		return nil, ServerFailure("Invalid refresh token TTL", err)
	}
	rt, err := g.refreshTokens.NewRefreshToken(ctx)
	if err != nil {
		return nil, ServerFailure("Failed to create refresh token", err)
	}
	if rt == nil {
		return nil, nil
	}
	rt.SetExpiry(g.now().Add(ttl))
	rt.SetAccessToken(accessToken)

	for attempt := 0; attempt < maxRandomTokenGenerationAttempts; attempt++ {
		id, err := generateUniqueIdentifier(40)
		if err != nil {
			return nil, err
		}
		rt.SetIdentifier(id)
		err = g.refreshTokens.PersistNewRefreshToken(ctx, rt)
		if err == nil {
			return rt, nil
		}
		if !errors.Is(err, ErrUniqueTokenIdentifier) {
			return nil, ServerFailure("Failed to persist refresh token", err)
		}
	}
	return nil, ErrUniqueTokenIdentifier
}

func generateUniqueIdentifier(byteLen int) (string, error) {
	if byteLen < 1 {
		return "", ServerFailure("Token identifier length must be positive", nil)
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", ServerFailure("Could not generate a random string", err)
	}
	return hex.EncodeToString(buf), nil
}

// HTTP request parameter parsing helpers.

type formValuesCacheKey struct{}

func parseFormValues(r *http.Request) (url.Values, error) {
	if r == nil {
		return nil, errors.New("nil request")
	}
	if cached, ok := r.Context().Value(formValuesCacheKey{}).(url.Values); ok {
		return cached, nil
	}
	if r.PostForm != nil {
		return r.PostForm, nil
	}
	if r.Body == nil {
		return url.Values{}, nil
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/x-www-form-urlencoded") {
		// Fall back to empty form if non-form body unless PostForm was populated.
		return url.Values{}, nil
	}
	limited := io.LimitReader(r.Body, DefaultMaxFormBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > DefaultMaxFormBytes {
		return nil, errors.New("request body too large")
	}
	vals, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, err
	}
	r.PostForm = vals
	return vals, nil
}

func getRequestParam(r *http.Request, name string, fallback string) (string, bool, error) {
	vals, err := parseFormValues(r)
	if err != nil {
		return "", false, InvalidRequest(name, "", err)
	}
	return extractSingleParam(vals, name, fallback)
}

func getQueryParam(r *http.Request, name string, fallback string) (string, bool, error) {
	if r == nil || r.URL == nil {
		return fallbackParam(fallback)
	}
	vals, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false, InvalidRequest(name, "", err)
	}
	return extractSingleParam(vals, name, fallback)
}

func extractSingleParam(vals url.Values, name, fallback string) (string, bool, error) {
	list, ok := vals[name]
	if ok && len(list) > 1 {
		return "", false, InvalidRequest(name, "", nil)
	}
	if ok && len(list) == 1 {
		trimmed := strings.TrimSpace(list[0])
		if trimmed != "" {
			return trimmed, true, nil
		}
	}
	return fallbackParam(fallback)
}

func fallbackParam(fallback string) (string, bool, error) {
	trimmed := strings.TrimSpace(fallback)
	if trimmed == "" {
		return "", false, nil
	}
	return trimmed, true, nil
}

// getBasicAuthCredentials parses an HTTP Basic Authorization header matching
// AbstractGrant::getBasicAuthCredentials.
func getBasicAuthCredentials(r *http.Request) (user string, pass string, ok bool) {
	if r == nil {
		return "", "", false
	}
	header := r.Header.Get("Authorization")
	if len(header) < 6 || !strings.EqualFold(header[:6], "Basic ") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(header[6:])
	if err != nil {
		return "", "", false
	}
	colon := slices.Index(decoded, ':')
	if colon <= 0 {
		return "", "", false
	}
	return string(decoded[:colon]), string(decoded[colon+1:]), true
}

func getClientCredentials(r *http.Request) (clientID, clientSecret string, err error) {
	basicUser, basicPass, _ := getBasicAuthCredentials(r)

	id, hasID, err := getRequestParam(r, "client_id", basicUser)
	if err != nil {
		return "", "", err
	}
	if !hasID {
		return "", "", InvalidRequest("client_id", "", nil)
	}

	secret, _, err := getRequestParam(r, "client_secret", basicPass)
	if err != nil {
		return "", "", err
	}
	return id, secret, nil
}

func (g *baseGrant) revokePair(ctx context.Context, p TokenPair) error {
	if p.RefreshID != "" {
		if err := g.refreshTokens.RevokeRefreshToken(ctx, p.RefreshID); err != nil {
			return ServerFailure("Failed to revoke refresh token", err)
		}
	}
	if err := g.deps.accessTokens.RevokeAccessToken(ctx, p.AccessID); err != nil {
		return ServerFailure("Failed to revoke access token", err)
	}
	return nil
}
func (g *baseGrant) closeFamily(ctx context.Context, root string) error {
	pairs, err := g.refreshTokens.CloseFamily(ctx, root)
	if err != nil {
		return ServerFailure("Failed to close token family", err)
	}
	for _, p := range pairs {
		if err := g.revokePair(ctx, p); err != nil {
			return err
		}
	}
	return nil
}
func (g *baseGrant) trackPair(ctx context.Context, root string, a AccessToken, r RefreshToken) error {
	p := TokenPair{AccessID: a.Identifier()}
	if r != nil {
		p.RefreshID = r.Identifier()
	}
	ok, err := g.refreshTokens.RecordTokens(ctx, root, p)
	if err == nil && ok {
		return nil
	}
	if e := g.revokePair(ctx, p); e != nil {
		return e
	}
	if err != nil {
		return ServerFailure("Failed to track issued tokens", err)
	}
	return InvalidGrant("Token family has been revoked")
}
