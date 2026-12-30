package oauth2server

import (
	"context"
	"time"
)

// ClientRepository loads and authenticates OAuth 2.0 clients.
//
// PHP equivalent: League\OAuth2\Server\Repositories\ClientRepositoryInterface.
type ClientRepository interface {
	GetClient(ctx context.Context, clientID string) (Client, error)
	ValidateClient(ctx context.Context, clientID, clientSecret, grantType string) (bool, error)
}

// ScopeRepository resolves and finalizes OAuth 2.0 scopes.
//
// PHP equivalent: League\OAuth2\Server\Repositories\ScopeRepositoryInterface.
type ScopeRepository interface {
	GetScope(ctx context.Context, identifier string) (Scope, error)
	FinalizeScopes(ctx context.Context, scopes []Scope, grantType string, client Client, userID, authCodeID string) ([]Scope, error)
}

// AccessTokenRepository creates, persists, and revokes access tokens.
//
// PHP equivalent: League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface.
type AccessTokenRepository interface {
	NewAccessToken(ctx context.Context, client Client, scopes []Scope, userID string) (AccessToken, error)
	PersistNewAccessToken(ctx context.Context, token AccessToken) error
	RevokeAccessToken(ctx context.Context, tokenID string) error
	IsAccessTokenRevoked(ctx context.Context, tokenID string) (bool, error)
}

// RefreshTokenRepository creates, persists, and revokes refresh tokens.
// Returning (nil, nil) from NewRefreshToken disables refresh token issuance.
//
// PHP equivalent: League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface.
type RefreshTokenRepository interface {
	TokenFamilyTracker
	// Atomically mark the identifier used. Return true if already used or revoked.
	ConsumeRefreshToken(ctx context.Context, id string) (alreadyConsumed bool, err error)
	NewRefreshToken(ctx context.Context) (RefreshToken, error)
	PersistNewRefreshToken(ctx context.Context, token RefreshToken) error
	RevokeRefreshToken(ctx context.Context, tokenID string) error
	IsRefreshTokenRevoked(ctx context.Context, tokenID string) (bool, error)
}

// AuthCodeRepository creates, persists, and revokes authorization codes.
//
// PHP equivalent: League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface.
type AuthCodeRepository interface {
	AuthCodeConsumer
	NewAuthCode(ctx context.Context) (AuthCode, error)
	PersistNewAuthCode(ctx context.Context, code AuthCode) error
	RevokeAuthCode(ctx context.Context, codeID string) error
	IsAuthCodeRevoked(ctx context.Context, codeID string) (bool, error)
}

// AuthCodeConsumer lets an AuthCodeRepository atomically mark an authorization code as consumed across
// processes or database transactions. It returns alreadyConsumed=true when the
// code was already used or revoked.
type AuthCodeConsumer interface {
	ConsumeAuthCode(ctx context.Context, codeID string) (alreadyConsumed bool, err error)
}

// TokenPair contains identifiers only.
type TokenPair struct{ AccessID, RefreshID string }

// TokenFamilyTracker is shared by authorization-code and refresh grants.
type TokenFamilyTracker interface {
	// TokenFamily returns the root or "refresh:"+id for an imported token.
	TokenFamily(ctx context.Context, id string) (string, error)
	// RecordTokens atomically appends unless closed, returning false if closed.
	RecordTokens(ctx context.Context, family string, pair TokenPair) (bool, error)
	// CloseFamily atomically closes even an empty family before returning all members.
	CloseFamily(ctx context.Context, family string) ([]TokenPair, error)
}

// UserRepository validates resource owner credentials for the legacy Password grant.
//
// PHP equivalent: League\OAuth2\Server\Repositories\UserRepositoryInterface.
type UserRepository interface {
	GetUserByCredentials(ctx context.Context, username, password, grantType string, client Client) (User, error)
}

// DeviceCodeRepository creates, persists, fetches, and revokes RFC 8628 device codes.
//
// PHP equivalent: League\OAuth2\Server\Repositories\DeviceCodeRepositoryInterface.
type DeviceCodeRepository interface {
	// DecideDeviceCode atomically decides a pending unexpired, unrevoked code once.
	DecideDeviceCode(ctx context.Context, id, user string, approved bool, now time.Time) (bool, error)
	// PollDeviceCode updates only pending polling fields and reports an early poll using whole seconds.
	PollDeviceCode(ctx context.Context, id string, now time.Time, minimum int) (bool, error)

	// Atomically mark the identifier used. Return true if already used or revoked.
	ConsumeDeviceCode(ctx context.Context, id string) (alreadyConsumed bool, err error)
	NewDeviceCode(ctx context.Context) (DeviceCode, error)
	PersistDeviceCode(ctx context.Context, code DeviceCode) error
	GetDeviceCode(ctx context.Context, deviceCode string) (DeviceCode, error)
	RevokeDeviceCode(ctx context.Context, codeID string) error
	IsDeviceCodeRevoked(ctx context.Context, codeID string) (bool, error)
}
