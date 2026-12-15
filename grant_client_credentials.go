package oauth2server

import (
	"net/http"
	"time"
)

// ClientCredentialsGrant implements the OAuth 2.0 Client Credentials grant (RFC 6749 §4.4).
// Only confidential clients are permitted.
//
// PHP equivalent: League\OAuth2\Server\Grant\ClientCredentialsGrant.
type ClientCredentialsGrant struct {
	baseGrant
}

// NewClientCredentialsGrant constructs a ClientCredentialsGrant.
func NewClientCredentialsGrant() *ClientCredentialsGrant {
	return &ClientCredentialsGrant{}
}

// Identifier returns "client_credentials".
func (*ClientCredentialsGrant) Identifier() string { return GrantTypeClientCredentials }

// CanRespondToAccessTokenRequest reports whether r has grant_type=client_credentials.
func (g *ClientCredentialsGrant) CanRespondToAccessTokenRequest(r *http.Request) bool {
	return g.canRespondToGrantType(r, g.Identifier())
}

// RespondToAccessTokenRequest authenticates a confidential client and issues an access token.
func (g *ClientCredentialsGrant) RespondToAccessTokenRequest(
	r *http.Request,
	responseType ResponseType,
	accessTokenTTL time.Duration,
) (ResponseType, error) {
	ctx := r.Context()
	client, err := g.validateClient(r, g.Identifier())
	if err != nil {
		return nil, err
	}
	if !client.IsConfidential() {
		g.emit(NewRequestEvent(EventClientAuthenticationFailed, r))
		return nil, InvalidClient(r)
	}

	scopeStr, _, err := getRequestParam(r, "scope", g.deps.defaultScope)
	if err != nil {
		return nil, err
	}
	scopes, err := g.validateScopes(ctx, splitScopes(scopeStr), "")
	if err != nil {
		return nil, err
	}
	finalizedScopes, err := g.deps.scopes.FinalizeScopes(ctx, scopes, g.Identifier(), client, "", "")
	if err != nil {
		return nil, ServerFailure("Failed to finalize scopes", err)
	}

	accessToken, err := g.issueAccessToken(ctx, accessTokenTTL, client, "", finalizedScopes)
	if err != nil {
		return nil, err
	}
	g.emit(NewRequestAccessTokenEvent(EventAccessTokenIssued, r, accessToken))
	responseType.SetAccessToken(accessToken)
	return responseType, nil
}
