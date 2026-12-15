package oauth2server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// RefreshTokenGrant implements the OAuth 2.0 Refresh Token grant (RFC 6749 §6)
// with refresh token rotation and revocation of previous tokens by default.
//
// PHP equivalent: League\OAuth2\Server\Grant\RefreshTokenGrant.
type RefreshTokenGrant struct {
	baseGrant
	rotateMu sync.Mutex
}

// NewRefreshTokenGrant creates a RefreshTokenGrant.
//
// PHP equivalent: new League\OAuth2\Server\Grant\RefreshTokenGrant($refreshTokenRepository).
func NewRefreshTokenGrant(refreshTokenRepo RefreshTokenRepository) (*RefreshTokenGrant, error) {
	if refreshTokenRepo == nil {
		return nil, fmt.Errorf("%w: refresh token repository is required", ErrInvalidConfig)
	}
	return &RefreshTokenGrant{
		baseGrant: baseGrant{
			refreshTokens:   refreshTokenRepo,
			refreshTokenTTL: DefaultRefreshTokenTTL,
		},
	}, nil
}

// Identifier returns "refresh_token".
func (*RefreshTokenGrant) Identifier() string { return GrantTypeRefreshToken }

// CanRespondToAccessTokenRequest reports whether r has grant_type=refresh_token.
func (g *RefreshTokenGrant) CanRespondToAccessTokenRequest(r *http.Request) bool {
	return g.canRespondToGrantType(r, g.Identifier())
}

// RespondToAccessTokenRequest validates and rotates a refresh token.
func (g *RefreshTokenGrant) RespondToAccessTokenRequest(
	r *http.Request,
	responseType ResponseType,
	accessTokenTTL time.Duration,
) (ResponseType, error) {
	ctx := r.Context()
	client, err := g.validateClient(r, g.Identifier())
	if err != nil {
		return nil, err
	}

	oldData, err := g.decryptOldRefreshToken(r, client.Identifier())
	if err != nil {
		return nil, err
	}

	// Validate requested scopes (defaulting to the refresh token's original scopes)
	// and strictly enforce no scope escalation.
	scopeStr, _, err := getRequestParam(r, "scope", strings.Join(oldData.Scopes, " "))
	if err != nil {
		return nil, err
	}
	scopes, err := g.validateScopes(ctx, splitScopes(scopeStr), "")
	if err != nil {
		return nil, err
	}
	for _, s := range scopes {
		if !slices.Contains(oldData.Scopes, s.Identifier()) {
			return nil, InvalidScope(s.Identifier(), "")
		}
	}

	userID := stringifyUserID(oldData.UserID)

	finalScopes, err := g.deps.scopes.FinalizeScopes(ctx, scopes, g.Identifier(), client, userID, "")
	if err != nil {
		return nil, ServerFailure("Failed to finalize scopes", err)
	}

	// Atomically verify not revoked and revoke old tokens to prevent concurrent refresh races.
	g.rotateMu.Lock()
	revoked, err := g.refreshTokens.IsRefreshTokenRevoked(ctx, oldData.RefreshTokenID)
	if err != nil {
		g.rotateMu.Unlock()
		return nil, ServerFailure("Failed to check refresh token status", err)
	}
	if revoked {
		g.rotateMu.Unlock()
		// Defense-in-depth: revoke associated access token on refresh token replay.
		if oldData.AccessTokenID != "" {
			_ = g.deps.accessTokens.RevokeAccessToken(ctx, oldData.AccessTokenID)
		}
		return nil, InvalidRefreshToken("Token has been revoked", nil)
	}
	if oldData.AccessTokenID != "" {
		if err := g.deps.accessTokens.RevokeAccessToken(ctx, oldData.AccessTokenID); err != nil {
			g.rotateMu.Unlock()
			return nil, ServerFailure("Failed to revoke old access token", err)
		}
	}
	if g.deps.revokeRefreshTokens {
		if err := g.refreshTokens.RevokeRefreshToken(ctx, oldData.RefreshTokenID); err != nil {
			g.rotateMu.Unlock()
			return nil, ServerFailure("Failed to revoke old refresh token", err)
		}
	}
	g.rotateMu.Unlock()

	accessToken, err := g.issueAccessToken(ctx, accessTokenTTL, client, userID, finalScopes)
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

func (g *RefreshTokenGrant) decryptOldRefreshToken(r *http.Request, clientID string) (*refreshTokenPayload, error) {
	encryptedToken, hasToken, err := getRequestParam(r, "refresh_token", "")
	if err != nil {
		return nil, err
	}
	if !hasToken {
		return nil, InvalidRequest("refresh_token", "", nil)
	}
	if g.deps.cipher == nil {
		return nil, InvalidRefreshToken("Cannot decrypt the refresh token", nil)
	}
	plain, err := g.deps.cipher.Decrypt(encryptedToken)
	if err != nil {
		return nil, InvalidRefreshToken("Cannot decrypt the refresh token", err)
	}

	var data refreshTokenPayload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil || data.RefreshTokenID == "" {
		return nil, InvalidRefreshToken("Cannot decrypt the refresh token", err)
	}

	if data.ClientID != clientID {
		g.emit(NewRequestEvent(EventRefreshTokenClientFailed, r))
		return nil, InvalidRefreshToken("Token is not linked to client", nil)
	}
	if data.ExpireTime < g.now().Unix() {
		return nil, InvalidRefreshToken("Token has expired", nil)
	}

	return &data, nil
}

func stringifyUserID(v any) string {
	switch u := v.(type) {
	case string:
		return u
	case json.Number:
		return u.String()
	case float64:
		return fmt.Sprintf("%.0f", u)
	default:
		return ""
	}
}
