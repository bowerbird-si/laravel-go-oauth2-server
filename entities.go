package oauth2server

import (
	"encoding/json"
	"slices"
	"time"
)

// Client represents a registered OAuth 2.0 client application.
//
// PHP equivalent: League\OAuth2\Server\Entities\ClientEntityInterface.
type Client interface {
	Identifier() string
	Name() string
	RedirectURIs() []string
	IsConfidential() bool
	SupportsGrantType(grantType string) bool
}

// Scope represents an OAuth 2.0 scope.
//
// PHP equivalent: League\OAuth2\Server\Entities\ScopeEntityInterface.
type Scope interface {
	Identifier() string
}

// User represents a resource owner (end user).
//
// PHP equivalent: League\OAuth2\Server\Entities\UserEntityInterface.
type User interface {
	Identifier() string
}

// Token defines fields shared by access tokens, auth codes, and device codes.
//
// PHP equivalent: League\OAuth2\Server\Entities\TokenInterface.
type Token interface {
	Identifier() string
	SetIdentifier(id string)
	Expiry() time.Time
	SetExpiry(expiry time.Time)
	UserIdentifier() string
	SetUserIdentifier(id string)
	Client() Client
	SetClient(client Client)
	Scopes() []Scope
	AddScope(scope Scope)
}

// AccessToken represents an issued OAuth 2.0 access token.
//
// PHP equivalent: League\OAuth2\Server\Entities\AccessTokenEntityInterface.
type AccessToken interface {
	Token
	SetPrivateKey(key *CryptKey)
	TokenString() (string, error)
}

// RefreshToken represents an issued OAuth 2.0 refresh token.
//
// PHP equivalent: League\OAuth2\Server\Entities\RefreshTokenEntityInterface.
type RefreshToken interface {
	Identifier() string
	SetIdentifier(id string)
	Expiry() time.Time
	SetExpiry(expiry time.Time)
	AccessToken() AccessToken
	SetAccessToken(token AccessToken)
}

// AuthCode represents an issued OAuth 2.0 authorization code.
//
// PHP equivalent: League\OAuth2\Server\Entities\AuthCodeEntityInterface.
type AuthCode interface {
	Token
	RedirectURI() string
	SetRedirectURI(uri string)
}

// DeviceCode represents an RFC 8628 device authorization code.
//
// PHP equivalent: League\OAuth2\Server\Entities\DeviceCodeEntityInterface.
type DeviceCode interface {
	Token
	UserCode() string
	SetUserCode(code string)
	VerificationURI() string
	SetVerificationURI(uri string)
	VerificationURIComplete() string
	LastPolledAt() *time.Time
	SetLastPolledAt(t time.Time)
	Interval() int
	SetInterval(seconds int)
	UserApproved() bool
	SetUserApproved(approved bool)
}

// ClientEntity is a concrete implementation of Client.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\ClientTrait.
type ClientEntity struct {
	ID            string
	ClientName    string
	Redirects     []string
	Confidential  bool
	AllowedGrants []string
}

// Identifier returns the client's unique identifier.
func (c *ClientEntity) Identifier() string { return c.ID }

// Name returns the client's human-readable name.
func (c *ClientEntity) Name() string { return c.ClientName }

// RedirectURIs returns a copy of the client's registered redirect URIs.
func (c *ClientEntity) RedirectURIs() []string { return slices.Clone(c.Redirects) }

// IsConfidential reports whether the client authenticates with a client secret.
func (c *ClientEntity) IsConfidential() bool { return c.Confidential }

// SupportsGrantType reports whether the client is authorized for grantType.
// When AllowedGrants is empty, all grant types are permitted (matching PHP's
// default ClientTrait behaviour).
func (c *ClientEntity) SupportsGrantType(grantType string) bool {
	if len(c.AllowedGrants) == 0 {
		return true
	}
	return slices.Contains(c.AllowedGrants, grantType)
}

// ScopeEntity is a concrete implementation of Scope.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\ScopeTrait.
type ScopeEntity struct {
	ID string
}

// Identifier returns the scope identifier.
func (s ScopeEntity) Identifier() string { return s.ID }

// MarshalJSON encodes the scope as its identifier string (matching PHP ScopeTrait::jsonSerialize).
func (s ScopeEntity) MarshalJSON() ([]byte, error) { return json.Marshal(s.ID) }

// UserEntity is a concrete implementation of User.
type UserEntity struct {
	ID string
}

// Identifier returns the user's unique identifier.
func (u UserEntity) Identifier() string { return u.ID }

type tokenBase struct {
	id       string
	expiry   time.Time
	userID   string
	client   Client
	scopes   []Scope
	scopeIDs map[string]struct{}
}

func (t *tokenBase) Identifier() string          { return t.id }
func (t *tokenBase) SetIdentifier(id string)     { t.id = id }
func (t *tokenBase) Expiry() time.Time           { return t.expiry }
func (t *tokenBase) SetExpiry(exp time.Time)     { t.expiry = exp }
func (t *tokenBase) UserIdentifier() string      { return t.userID }
func (t *tokenBase) SetUserIdentifier(id string) { t.userID = id }
func (t *tokenBase) Client() Client              { return t.client }
func (t *tokenBase) SetClient(c Client)          { t.client = c }
func (t *tokenBase) Scopes() []Scope             { return slices.Clone(t.scopes) }
func (t *tokenBase) AddScope(s Scope) {
	if s == nil {
		return
	}
	if t.scopeIDs == nil {
		t.scopeIDs = make(map[string]struct{})
	}
	id := s.Identifier()
	if _, ok := t.scopeIDs[id]; ok {
		return
	}
	t.scopeIDs[id] = struct{}{}
	t.scopes = append(t.scopes, s)
}

// AccessTokenEntity is the default JWT-backed AccessToken implementation.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\AccessTokenTrait.
type AccessTokenEntity struct {
	tokenBase
	privateKey *CryptKey
	algorithm  Algorithm
	keyID      string
	clock      Clock
	extra      map[string]any
}

// SetPrivateKey sets the signing key used by TokenString.
func (a *AccessTokenEntity) SetPrivateKey(key *CryptKey) { a.privateKey = key }

// SetJWTAlgorithm pins a specific asymmetric signing algorithm for TokenString.
func (a *AccessTokenEntity) SetJWTAlgorithm(alg Algorithm) { a.algorithm = alg }

// SetJWTKeyID sets the protected kid header for TokenString.
func (a *AccessTokenEntity) SetJWTKeyID(kid string) { a.keyID = kid }

// SetClock sets the clock used for iat and nbf claims when signing.
func (a *AccessTokenEntity) SetClock(clock Clock) { a.clock = clock }

// SetExtraClaims sets custom claims included in the signed JWT.
func (a *AccessTokenEntity) SetExtraClaims(claims map[string]any) { a.extra = claims }

// TokenString signs and returns the compact JWT representation of this access token.
//
// PHP equivalent: AccessTokenTrait::toString.
func (a *AccessTokenEntity) TokenString() (string, error) {
	var opts []JWTOption
	if a.algorithm != "" {
		opts = append(opts, WithJWTAlgorithm(a.algorithm))
	}
	if a.keyID != "" {
		opts = append(opts, WithJWTKeyID(a.keyID))
	}
	if a.clock != nil {
		opts = append(opts, WithJWTClock(a.clock))
	}
	if len(a.extra) > 0 {
		opts = append(opts, WithJWTExtraClaims(a.extra))
	}
	return SignAccessToken(a, a.privateKey, opts...)
}

// RefreshTokenEntity is the default RefreshToken implementation.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\RefreshTokenTrait.
type RefreshTokenEntity struct {
	id          string
	expiry      time.Time
	accessToken AccessToken
}

// Identifier returns the refresh token identifier.
func (r *RefreshTokenEntity) Identifier() string { return r.id }

// SetIdentifier sets the refresh token identifier.
func (r *RefreshTokenEntity) SetIdentifier(id string) { r.id = id }

// Expiry returns the refresh token expiry time.
func (r *RefreshTokenEntity) Expiry() time.Time { return r.expiry }

// SetExpiry sets the refresh token expiry time.
func (r *RefreshTokenEntity) SetExpiry(exp time.Time) { r.expiry = exp }

// AccessToken returns the associated access token.
func (r *RefreshTokenEntity) AccessToken() AccessToken { return r.accessToken }

// SetAccessToken sets the associated access token.
func (r *RefreshTokenEntity) SetAccessToken(t AccessToken) { r.accessToken = t }

// AuthCodeEntity is the default AuthCode implementation.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\AuthCodeTrait.
type AuthCodeEntity struct {
	tokenBase
	redirectURI string
}

// RedirectURI returns the redirect URI bound to this authorization code.
func (a *AuthCodeEntity) RedirectURI() string { return a.redirectURI }

// SetRedirectURI sets the redirect URI bound to this authorization code.
func (a *AuthCodeEntity) SetRedirectURI(uri string) { a.redirectURI = uri }

// DeviceCodeEntity is the default RFC 8628 DeviceCode implementation.
//
// PHP equivalent: League\OAuth2\Server\Entities\Traits\DeviceCodeTrait.
type DeviceCodeEntity struct {
	tokenBase
	userApproved    bool
	interval        int
	userCode        string
	verificationURI string
	lastPolledAt    *time.Time
}

// UserCode returns the short user-facing code.
func (d *DeviceCodeEntity) UserCode() string { return d.userCode }

// SetUserCode sets the short user-facing code.
func (d *DeviceCodeEntity) SetUserCode(code string) { d.userCode = code }

// VerificationURI returns the end-user verification URI.
func (d *DeviceCodeEntity) VerificationURI() string { return d.verificationURI }

// SetVerificationURI sets the end-user verification URI.
func (d *DeviceCodeEntity) SetVerificationURI(uri string) { d.verificationURI = uri }

// VerificationURIComplete returns the verification URI with user_code appended.
func (d *DeviceCodeEntity) VerificationURIComplete() string {
	return d.verificationURI + "?user_code=" + d.userCode
}

// LastPolledAt returns the timestamp of the last pending token poll, if any.
func (d *DeviceCodeEntity) LastPolledAt() *time.Time {
	if d.lastPolledAt == nil {
		return nil
	}
	t := *d.lastPolledAt
	return &t
}

// SetLastPolledAt updates the timestamp of the last pending token poll.
func (d *DeviceCodeEntity) SetLastPolledAt(t time.Time) {
	cp := t
	d.lastPolledAt = &cp
}

// Interval returns the polling interval in seconds (defaults to 5).
func (d *DeviceCodeEntity) Interval() int {
	if d.interval <= 0 {
		return DefaultDeviceRetryInterval
	}
	return d.interval
}

// SetInterval sets the polling interval in seconds.
func (d *DeviceCodeEntity) SetInterval(seconds int) { d.interval = seconds }

// UserApproved reports whether the end user approved the device authorization request.
func (d *DeviceCodeEntity) UserApproved() bool { return d.userApproved }

// SetUserApproved records whether the end user approved or denied the request.
func (d *DeviceCodeEntity) SetUserApproved(approved bool) { d.userApproved = approved }

// scopeIdentifiers extracts identifier strings from a slice of Scope entities.
func scopeIdentifiers(scopes []Scope) []string {
	ids := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s != nil {
			ids = append(ids, s.Identifier())
		}
	}
	return ids
}
