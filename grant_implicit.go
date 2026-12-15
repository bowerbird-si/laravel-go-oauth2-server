package oauth2server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// ImplicitGrantOption configures a legacy ImplicitGrant.
type ImplicitGrantOption func(*ImplicitGrant) error

// WithQueryDelimiter overrides the delimiter used for redirect parameters on
// ImplicitGrant (default "#"; only "#" and "?" are accepted).
func WithQueryDelimiter(delimiter string) ImplicitGrantOption {
	return func(g *ImplicitGrant) error {
		if delimiter != "#" && delimiter != "?" {
			return fmt.Errorf("%w: implicit grant query delimiter must be '#' or '?'", ErrInvalidConfig)
		}
		g.queryDelimiter = delimiter
		return nil
	}
}

// ImplicitGrant implements the legacy OAuth 2.0 Implicit grant (RFC 6749 §4.2).
//
// Security notice: The Implicit grant is discouraged by RFC 9700 (OAuth 2.0
// Security Best Current Practice) and removed in OAuth 2.1 because access
// tokens are exposed in redirect URIs and browser history without sender
// constraining or client authentication. Prefer AuthCodeGrant with PKCE.
//
// PHP equivalent: League\OAuth2\Server\Grant\ImplicitGrant.
type ImplicitGrant struct {
	baseGrant
	accessTokenTTL time.Duration
	queryDelimiter string
}

// NewImplicitGrant constructs a legacy ImplicitGrant.
//
// PHP equivalent: new League\OAuth2\Server\Grant\ImplicitGrant($accessTokenTTL, $queryDelimiter).
func NewImplicitGrant(accessTokenTTL time.Duration, opts ...ImplicitGrantOption) (*ImplicitGrant, error) {
	if accessTokenTTL <= 0 {
		return nil, fmt.Errorf("%w: access token TTL must be positive", ErrInvalidConfig)
	}
	g := &ImplicitGrant{
		accessTokenTTL: accessTokenTTL,
		queryDelimiter: "#",
	}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(g); err != nil {
				return nil, err
			}
		}
	}
	return g, nil
}

// SetRefreshTokenTTL returns an error because ImplicitGrant never issues refresh tokens.
func (*ImplicitGrant) SetRefreshTokenTTL(time.Duration) error {
	return errors.New("the implicit grant does not return refresh tokens")
}

// Identifier returns "implicit".
func (*ImplicitGrant) Identifier() string { return GrantTypeImplicit }

// CanRespondToAccessTokenRequest always returns false for ImplicitGrant.
func (*ImplicitGrant) CanRespondToAccessTokenRequest(*http.Request) bool { return false }

// RespondToAccessTokenRequest always returns an error for ImplicitGrant.
func (*ImplicitGrant) RespondToAccessTokenRequest(*http.Request, ResponseType, time.Duration) (ResponseType, error) {
	return nil, errors.New("the implicit grant does not respond to access token requests")
}

// CanRespondToAuthorizationRequest reports whether r has response_type=token and client_id.
func (*ImplicitGrant) CanRespondToAuthorizationRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	return q.Get("response_type") == "token" && q.Has("client_id")
}

// ValidateAuthorizationRequest validates an incoming implicit authorization request.
func (g *ImplicitGrant) ValidateAuthorizationRequest(r *http.Request) (*AuthorizationRequest, error) {
	basicUser, _, _ := getBasicAuthCredentials(r)
	clientID, hasClientID, err := getQueryParam(r, "client_id", basicUser)
	if err != nil {
		return nil, err
	}
	if !hasClientID {
		return nil, InvalidRequest("client_id", "", nil)
	}

	client, err := g.getClientOrFail(r, clientID, g.Identifier())
	if err != nil {
		return nil, err
	}

	redirectURI, hasRedirectURI, err := getQueryParam(r, "redirect_uri", "")
	if err != nil {
		return nil, err
	}

	var effectiveRedirectURI string
	if hasRedirectURI {
		if err := g.validateRedirectURI(r, redirectURI, client); err != nil {
			return nil, err
		}
		effectiveRedirectURI = redirectURI
	} else {
		effectiveRedirectURI, err = g.defaultClientRedirectURI(r, client)
		if err != nil {
			return nil, err
		}
	}

	state, hasState, err := getQueryParam(r, "state", "")
	if err != nil {
		return nil, err
	}

	scopeStr, _, err := getQueryParam(r, "scope", g.deps.defaultScope)
	if err != nil {
		return nil, err
	}

	var errorRedirectParams []kvParam
	if hasState {
		errorRedirectParams = []kvParam{{key: "state", value: state, present: true}}
	}
	errorRedirectURI := MakeRedirectURI(effectiveRedirectURI, errorRedirectParams, g.queryDelimiter)

	scopes, err := g.validateScopes(r.Context(), splitScopes(scopeStr), errorRedirectURI)
	if err != nil {
		if se, ok := err.(*ServerError); ok && g.queryDelimiter == "#" {
			se.UseFragment = true
		}
		return nil, err
	}

	return &AuthorizationRequest{
		GrantTypeID:        g.Identifier(),
		Client:             client,
		Scopes:             scopes,
		RedirectURI:        redirectURI,
		RedirectURIPresent: hasRedirectURI,
		State:              state,
		StatePresent:       hasState,
	}, nil
}

// CompleteAuthorizationRequest completes an approved or denied implicit authorization request.
func (g *ImplicitGrant) CompleteAuthorizationRequest(ctx context.Context, authReq *AuthorizationRequest) (ResponseType, error) {
	if authReq == nil || authReq.User == nil || authReq.User.Identifier() == "" {
		return nil, errors.New("a User entity must be set on the AuthorizationRequest")
	}
	if authReq.Client == nil {
		return nil, errors.New("a Client entity must be set on the AuthorizationRequest")
	}

	finalRedirectURI := authReq.RedirectURI
	if !authReq.RedirectURIPresent {
		uris := authReq.Client.RedirectURIs()
		if len(uris) == 0 || !isSafeRedirectTarget(uris[0]) {
			return nil, ServerFailure("Client has no valid redirect URI", nil)
		}
		finalRedirectURI = uris[0]
	} else if !NewRedirectURIValidator(authReq.Client.RedirectURIs()).ValidateRedirectURI(finalRedirectURI) {
		return nil, ServerFailure("Authorization request redirect URI is not registered for client", nil)
	}

	if authReq.AuthorizationApproved {
		finalScopes, err := g.deps.scopes.FinalizeScopes(ctx, authReq.Scopes, g.Identifier(), authReq.Client, authReq.User.Identifier(), "")
		if err != nil {
			return nil, ServerFailure("Failed to finalize scopes", err)
		}
		accessToken, err := g.issueAccessToken(ctx, g.accessTokenTTL, authReq.Client, authReq.User.Identifier(), finalScopes)
		if err != nil {
			return nil, err
		}
		tokenStr, err := accessToken.TokenString()
		if err != nil {
			return nil, ServerFailure("Failed to sign access token", err)
		}
		expiresIn := accessToken.Expiry().Unix() - g.now().Unix()
		params := []kvParam{
			{key: "access_token", value: tokenStr, present: true},
			{key: "token_type", value: "Bearer", present: true},
			{key: "expires_in", value: strconv.FormatInt(expiresIn, 10), present: true},
			{key: "state", value: authReq.State, present: authReq.StatePresent},
		}
		return NewRedirectResponse(MakeRedirectURI(finalRedirectURI, params, g.queryDelimiter)), nil
	}

	params := []kvParam{
		{key: "state", value: authReq.State, present: authReq.StatePresent},
	}
	err := AccessDenied(
		"The user denied the request",
		MakeRedirectURI(finalRedirectURI, params, g.queryDelimiter),
		nil,
	)
	if g.queryDelimiter == "#" {
		err.UseFragment = true
	}
	return nil, err
}
