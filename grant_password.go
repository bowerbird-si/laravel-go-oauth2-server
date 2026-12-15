package oauth2server

import (
	"fmt"
	"net/http"
	"time"
)

// PasswordGrant implements the legacy OAuth 2.0 Resource Owner Password
// Credentials grant (RFC 6749 §4.3).
//
// Security notice: The Password grant is discouraged by RFC 9700 (OAuth 2.0
// Security Best Current Practice) and removed in OAuth 2.1 because it exposes
// end-user passwords directly to client applications. Prefer AuthCodeGrant with
// PKCE for new applications.
//
// PHP equivalent: League\OAuth2\Server\Grant\PasswordGrant.
type PasswordGrant struct {
	baseGrant
}

// NewPasswordGrant constructs a legacy PasswordGrant.
//
// PHP equivalent: new League\OAuth2\Server\Grant\PasswordGrant($userRepository, $refreshTokenRepository).
func NewPasswordGrant(userRepo UserRepository, refreshTokenRepo RefreshTokenRepository) (*PasswordGrant, error) {
	if userRepo == nil {
		return nil, fmt.Errorf("%w: user repository is required", ErrInvalidConfig)
	}
	if refreshTokenRepo == nil {
		return nil, fmt.Errorf("%w: refresh token repository is required", ErrInvalidConfig)
	}
	return &PasswordGrant{
		baseGrant: baseGrant{
			users:           userRepo,
			refreshTokens:   refreshTokenRepo,
			refreshTokenTTL: DefaultRefreshTokenTTL,
		},
	}, nil
}

// Identifier returns "password".
func (*PasswordGrant) Identifier() string { return GrantTypePassword }

// CanRespondToAccessTokenRequest reports whether r has grant_type=password.
func (g *PasswordGrant) CanRespondToAccessTokenRequest(r *http.Request) bool {
	return g.canRespondToGrantType(r, g.Identifier())
}

// RespondToAccessTokenRequest validates client and user credentials and issues tokens.
func (g *PasswordGrant) RespondToAccessTokenRequest(
	r *http.Request,
	responseType ResponseType,
	accessTokenTTL time.Duration,
) (ResponseType, error) {
	ctx := r.Context()
	client, err := g.validateClient(r, g.Identifier())
	if err != nil {
		return nil, err
	}

	scopeStr, _, err := getRequestParam(r, "scope", g.deps.defaultScope)
	if err != nil {
		return nil, err
	}
	scopes, err := g.validateScopes(ctx, splitScopes(scopeStr), "")
	if err != nil {
		return nil, err
	}

	username, hasUser, err := getRequestParam(r, "username", "")
	if err != nil {
		return nil, err
	}
	if !hasUser {
		return nil, InvalidRequest("username", "", nil)
	}

	password, hasPass, err := getRequestParam(r, "password", "")
	if err != nil {
		return nil, err
	}
	if !hasPass {
		return nil, InvalidRequest("password", "", nil)
	}

	user, err := g.users.GetUserByCredentials(ctx, username, password, g.Identifier(), client)
	if err != nil {
		return nil, ServerFailure("Failed to authenticate user credentials", err)
	}
	if user == nil || user.Identifier() == "" {
		g.emit(NewRequestEvent(EventUserAuthenticationFailed, r))
		return nil, InvalidCredentials()
	}

	finalizedScopes, err := g.deps.scopes.FinalizeScopes(ctx, scopes, g.Identifier(), client, user.Identifier(), "")
	if err != nil {
		return nil, ServerFailure("Failed to finalize scopes", err)
	}

	accessToken, err := g.issueAccessToken(ctx, accessTokenTTL, client, user.Identifier(), finalizedScopes)
	if err != nil {
		return nil, err
	}
	g.emit(NewRequestAccessTokenEvent(EventAccessTokenIssued, r, accessToken))
	responseType.SetAccessToken(accessToken)

	refreshToken, err := g.issueRefreshToken(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if refreshToken != nil {
		g.emit(NewRequestRefreshTokenEvent(EventRefreshTokenIssued, r, refreshToken))
		responseType.SetRefreshToken(refreshToken)
	}

	return responseType, nil
}
