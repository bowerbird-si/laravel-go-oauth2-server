package oauth2server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxInMemoryAuthCodeReplayEntries = 10_000

type issuedTokenPair struct {
	accessTokenID  string
	refreshTokenID string
	expiresAt      int64
}

type authCodePayload struct {
	ClientID            string   `json:"client_id"`
	RedirectURI         *string  `json:"redirect_uri"`
	AuthCodeID          string   `json:"auth_code_id"`
	Scopes              []string `json:"scopes"`
	UserID              string   `json:"user_id"`
	ExpireTime          int64    `json:"expire_time"`
	CodeChallenge       *string  `json:"code_challenge"`
	CodeChallengeMethod *string  `json:"code_challenge_method"`
}

// AuthCodeGrantOption configures an AuthCodeGrant.
type AuthCodeGrantOption func(*AuthCodeGrant)

// WithAllowPlainCodeChallenge enables the RFC 7636 "plain" PKCE method in
// addition to "S256". Disabled by default for security (S256 enforced).
func WithAllowPlainCodeChallenge(allow bool) AuthCodeGrantOption {
	return func(g *AuthCodeGrant) {
		g.allowPlainCodeChallenge = allow
		g.rebuildVerifiers()
	}
}

// WithRequireCodeChallengeForPublicClients controls whether public clients must
// send a PKCE code_challenge (default true).
func WithRequireCodeChallengeForPublicClients(required bool) AuthCodeGrantOption {
	return func(g *AuthCodeGrant) {
		g.requireCodeChallengeForPublicClients = required
	}
}

// AuthCodeGrant implements the OAuth 2.0 Authorization Code grant with RFC 7636
// PKCE, single-use authorization code enforcement, and replay detection that
// revokes previously issued tokens.
//
// PHP equivalent: League\OAuth2\Server\Grant\AuthCodeGrant.
type AuthCodeGrant struct {
	baseGrant
	authCodeTTL                          time.Duration
	requireCodeChallengeForPublicClients bool
	allowPlainCodeChallenge              bool
	verifiers                            map[string]CodeChallengeVerifier

	redeemMu  sync.Mutex
	replayMap map[string]issuedTokenPair
}

// NewAuthCodeGrant creates an Authorization Code grant.
//
// PHP equivalent: new League\OAuth2\Server\Grant\AuthCodeGrant($authCodeRepo, $refreshTokenRepo, $authCodeTTL).
func NewAuthCodeGrant(
	authCodeRepo AuthCodeRepository,
	refreshTokenRepo RefreshTokenRepository,
	authCodeTTL time.Duration,
	opts ...AuthCodeGrantOption,
) (*AuthCodeGrant, error) {
	if authCodeRepo == nil {
		return nil, fmt.Errorf("%w: auth code repository is required", ErrInvalidConfig)
	}
	if authCodeTTL <= 0 {
		return nil, fmt.Errorf("%w: auth code TTL must be positive", ErrInvalidConfig)
	}
	g := &AuthCodeGrant{
		baseGrant: baseGrant{
			authCodes:       authCodeRepo,
			refreshTokens:   refreshTokenRepo,
			refreshTokenTTL: DefaultRefreshTokenTTL,
		},
		authCodeTTL:                          authCodeTTL,
		requireCodeChallengeForPublicClients: true,
		allowPlainCodeChallenge:              false,
		replayMap:                            make(map[string]issuedTokenPair),
	}
	g.rebuildVerifiers()
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}
	return g, nil
}

func (g *AuthCodeGrant) rebuildVerifiers() {
	g.verifiers = map[string]CodeChallengeVerifier{
		"S256": S256Verifier{},
	}
	if g.allowPlainCodeChallenge {
		g.verifiers["plain"] = PlainVerifier{}
	}
}

// DisableRequireCodeChallengeForPublicClients disables the PKCE requirement for
// public clients. Disabling PKCE weakens public client security.
//
// PHP equivalent: AuthCodeGrant::disableRequireCodeChallengeForPublicClients.
func (g *AuthCodeGrant) DisableRequireCodeChallengeForPublicClients() {
	g.requireCodeChallengeForPublicClients = false
}

// Identifier returns "authorization_code".
func (*AuthCodeGrant) Identifier() string { return GrantTypeAuthorizationCode }

// CanRespondToAuthorizationRequest reports whether r has response_type=code and a client_id.
func (*AuthCodeGrant) CanRespondToAuthorizationRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	return q.Get("response_type") == "code" && q.Has("client_id")
}

// CanRespondToAccessTokenRequest reports whether r has grant_type=authorization_code.
func (g *AuthCodeGrant) CanRespondToAccessTokenRequest(r *http.Request) bool {
	return g.canRespondToGrantType(r, g.Identifier())
}

// ValidateAuthorizationRequest validates an incoming authorization request.
func (g *AuthCodeGrant) ValidateAuthorizationRequest(r *http.Request) (*AuthorizationRequest, error) {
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
	errorRedirectURI := MakeRedirectURI(effectiveRedirectURI, errorRedirectParams, "?")

	scopes, err := g.validateScopes(r.Context(), splitScopes(scopeStr), errorRedirectURI)
	if err != nil {
		return nil, err
	}

	authReq := &AuthorizationRequest{
		GrantTypeID:        g.Identifier(),
		Client:             client,
		Scopes:             scopes,
		RedirectURI:        redirectURI,
		RedirectURIPresent: hasRedirectURI,
		State:              state,
		StatePresent:       hasState,
	}

	codeChallenge, hasChallenge, err := getQueryParam(r, "code_challenge", "")
	if err != nil {
		return nil, err
	}

	if hasChallenge {
		defaultMethod := ""
		if g.allowPlainCodeChallenge {
			defaultMethod = "plain"
		}
		method, hasMethod, err := getQueryParam(r, "code_challenge_method", defaultMethod)
		if err != nil {
			return nil, err
		}
		if !hasMethod {
			return nil, InvalidRequest(
				"code_challenge_method",
				"Code challenge method must be provided when `code_challenge` is set.",
				nil,
			)
		}
		if _, ok := g.verifiers[method]; !ok {
			return nil, InvalidRequest(
				"code_challenge_method",
				"Code challenge method must be one of "+g.supportedMethodsHint(),
				nil,
			)
		}
		if !ValidCodeChallenge(codeChallenge) {
			return nil, InvalidRequest(
				"code_challenge",
				"Code challenge must follow the specifications of RFC-7636.",
				nil,
			)
		}
		authReq.CodeChallenge = codeChallenge
		authReq.CodeChallengeMethod = method
	} else if g.requireCodeChallengeForPublicClients && !client.IsConfidential() {
		return nil, InvalidRequest("code_challenge", "Code challenge must be provided for public clients", nil)
	}

	return authReq, nil
}

func (g *AuthCodeGrant) supportedMethodsHint() string {
	methods := make([]string, 0, len(g.verifiers))
	for m := range g.verifiers {
		methods = append(methods, m)
	}
	sort.Strings(methods)
	parts := make([]string, len(methods))
	for i, m := range methods {
		parts[i] = "`" + m + "`"
	}
	return strings.Join(parts, ", ")
}

// CompleteAuthorizationRequest completes an approved or denied authorization request.
func (g *AuthCodeGrant) CompleteAuthorizationRequest(ctx context.Context, authReq *AuthorizationRequest) (ResponseType, error) {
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
		authCode, err := g.issueAuthCode(
			ctx,
			g.authCodeTTL,
			authReq.Client,
			authReq.User.Identifier(),
			authReq.RedirectURI,
			authReq.RedirectURIPresent,
			authReq.Scopes,
		)
		if err != nil {
			return nil, err
		}

		var redirectPtr *string
		if authReq.RedirectURIPresent {
			v := authCode.RedirectURI()
			redirectPtr = &v
		}
		var challengePtr, methodPtr *string
		if authReq.CodeChallenge != "" {
			c := authReq.CodeChallenge
			m := authReq.CodeChallengeMethod
			challengePtr = &c
			methodPtr = &m
		}

		payload := authCodePayload{
			ClientID:            authCode.Client().Identifier(),
			RedirectURI:         redirectPtr,
			AuthCodeID:          authCode.Identifier(),
			Scopes:              scopeIdentifiers(authCode.Scopes()),
			UserID:              authCode.UserIdentifier(),
			ExpireTime:          authCode.Expiry().Unix(),
			CodeChallenge:       challengePtr,
			CodeChallengeMethod: methodPtr,
		}
		rawJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, ServerFailure("Failed to encode authorization code payload", err)
		}
		if g.deps.cipher == nil {
			return nil, ServerFailure("Encryption key not set when attempting to encrypt", nil)
		}
		encryptedCode, err := g.deps.cipher.Encrypt(rawJSON)
		if err != nil {
			return nil, ServerFailure("Failed to encrypt authorization code", err)
		}

		params := []kvParam{
			{key: "code", value: encryptedCode, present: true},
			{key: "state", value: authReq.State, present: authReq.StatePresent},
		}
		return NewRedirectResponse(MakeRedirectURI(finalRedirectURI, params, "?")), nil
	}

	params := []kvParam{
		{key: "state", value: authReq.State, present: authReq.StatePresent},
	}
	return nil, AccessDenied(
		"The user denied the request",
		MakeRedirectURI(finalRedirectURI, params, "?"),
		nil,
	)
}

// RespondToAccessTokenRequest exchanges an authorization code for access and
// optional refresh tokens, enforcing single-use redemption and replay revocation.
func (g *AuthCodeGrant) RespondToAccessTokenRequest(
	r *http.Request,
	responseType ResponseType,
	accessTokenTTL time.Duration,
) (ResponseType, error) {
	ctx := r.Context()
	client, err := g.validateClient(r, g.Identifier())
	if err != nil {
		return nil, err
	}

	encryptedCode, hasCode, err := getRequestParam(r, "code", "")
	if err != nil {
		return nil, err
	}
	if !hasCode {
		return nil, InvalidRequest("code", "", nil)
	}

	if g.deps.cipher == nil {
		return nil, InvalidRequest("code", "Issue decrypting the authorization code", errors.New("encryption key not set"))
	}
	decrypted, err := g.deps.cipher.Decrypt(encryptedCode)
	if err != nil {
		return nil, InvalidGrant("Cannot validate the provided authorization code")
	}

	var payload authCodePayload
	if err := json.Unmarshal(decrypted, &payload); err != nil {
		return nil, InvalidRequest("code", "Authorization code malformed", err)
	}

	if err := g.validateAuthCodePayload(r, &payload, client); err != nil {
		return nil, err
	}

	validatedScopes, err := g.validateScopes(ctx, payload.Scopes, "")
	if err != nil {
		return nil, err
	}
	finalScopes, err := g.deps.scopes.FinalizeScopes(ctx, validatedScopes, g.Identifier(), client, payload.UserID, payload.AuthCodeID)
	if err != nil {
		return nil, ServerFailure("Failed to finalize scopes", err)
	}

	codeVerifier, hasVerifier, err := getRequestParam(r, "code_verifier", "")
	if err != nil {
		return nil, err
	}

	// Block PKCE downgrade attack: verifier supplied when no challenge was bound.
	if (payload.CodeChallenge == nil || *payload.CodeChallenge == "") && hasVerifier {
		return nil, InvalidRequest("code_challenge", "code_verifier received when no code_challenge is present", nil)
	}
	if payload.CodeChallenge != nil && *payload.CodeChallenge != "" {
		if err := g.validateCodeChallenge(&payload, codeVerifier, hasVerifier); err != nil {
			return nil, err
		}
	}

	// Atomically consume the authorization code before minting tokens so concurrent
	// requests cannot redeem the same code twice.
	alreadyConsumed, err := g.consumeAuthCode(ctx, payload.AuthCodeID)
	if err != nil {
		return nil, ServerFailure("Failed to consume authorization code", err)
	}
	if alreadyConsumed {
		g.revokeReplayedAuthCodeTokens(ctx, payload.AuthCodeID)
		return nil, InvalidGrant("Authorization code has been revoked")
	}

	accessToken, err := g.issueAccessToken(ctx, accessTokenTTL, client, payload.UserID, finalScopes)
	if err != nil {
		return nil, err
	}
	g.emit(NewRequestAccessTokenEvent(EventAccessTokenIssued, r, accessToken))
	responseType.SetAccessToken(accessToken)

	refreshToken, err := g.issueRefreshToken(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	refreshID := ""
	if refreshToken != nil {
		refreshID = refreshToken.Identifier()
		g.emit(NewRequestRefreshTokenEvent(EventRefreshTokenIssued, r, refreshToken))
		responseType.SetRefreshToken(refreshToken)
	}

	g.recordIssuedAuthCodeTokens(ctx, payload.AuthCodeID, accessToken.Identifier(), refreshID, accessToken.Expiry().Unix())

	return responseType, nil
}

func (g *AuthCodeGrant) validateAuthCodePayload(r *http.Request, payload *authCodePayload, client Client) error {
	if payload.AuthCodeID == "" {
		return InvalidRequest("code", "Authorization code malformed", nil)
	}
	if g.now().Unix() > payload.ExpireTime {
		return InvalidGrant("Authorization code has expired")
	}
	revoked, err := g.authCodes.IsAuthCodeRevoked(r.Context(), payload.AuthCodeID)
	if err != nil {
		return ServerFailure("Failed to check authorization code status", err)
	}
	if revoked {
		g.revokeReplayedAuthCodeTokens(r.Context(), payload.AuthCodeID)
		return InvalidGrant("Authorization code has been revoked")
	}
	if payload.ClientID != client.Identifier() {
		return InvalidRequest("code", "Authorization code was not issued to this client", nil)
	}

	redirectURI, hasRedirectURI, err := getRequestParam(r, "redirect_uri", "")
	if err != nil {
		return err
	}
	if payload.RedirectURI != nil && !hasRedirectURI {
		return InvalidRequest("redirect_uri", "", nil)
	}
	if hasRedirectURI && (payload.RedirectURI == nil || *payload.RedirectURI != redirectURI) {
		return InvalidRequest("redirect_uri", "Invalid redirect URI", nil)
	}
	return nil
}

func (g *AuthCodeGrant) validateCodeChallenge(payload *authCodePayload, codeVerifier string, hasVerifier bool) error {
	if !hasVerifier {
		return InvalidRequest("code_verifier", "", nil)
	}
	if !ValidCodeVerifier(codeVerifier) {
		return InvalidRequest("code_verifier", "Code Verifier must follow the specifications of RFC-7636.", nil)
	}
	if payload.CodeChallengeMethod == nil || *payload.CodeChallengeMethod == "" {
		return ServerFailure("Unsupported code challenge method ``", nil)
	}
	method := *payload.CodeChallengeMethod
	verifier, ok := g.verifiers[method]
	if !ok {
		return ServerFailure(fmt.Sprintf("Unsupported code challenge method `%s`", method), nil)
	}
	if payload.CodeChallenge == nil || !verifier.VerifyCodeChallenge(codeVerifier, *payload.CodeChallenge) {
		return InvalidGrant("Failed to verify `code_verifier`.")
	}
	return nil
}

func (g *AuthCodeGrant) consumeAuthCode(ctx context.Context, codeID string) (bool, error) {
	if consumer, ok := g.authCodes.(AuthCodeConsumer); ok {
		return consumer.ConsumeAuthCode(ctx, codeID)
	}
	g.redeemMu.Lock()
	defer g.redeemMu.Unlock()
	revoked, err := g.authCodes.IsAuthCodeRevoked(ctx, codeID)
	if err != nil {
		return false, err
	}
	if revoked {
		return true, nil
	}
	if err := g.authCodes.RevokeAuthCode(ctx, codeID); err != nil {
		return false, err
	}
	return false, nil
}

func (g *AuthCodeGrant) recordIssuedAuthCodeTokens(ctx context.Context, authCodeID, accessTokenID, refreshTokenID string, expiresAt int64) {
	if tracker, ok := g.authCodes.(AuthCodeTokenTracker); ok {
		_ = tracker.RecordAuthCodeTokens(ctx, authCodeID, accessTokenID, refreshTokenID)
	}
	g.redeemMu.Lock()
	defer g.redeemMu.Unlock()
	if len(g.replayMap) >= maxInMemoryAuthCodeReplayEntries {
		now := g.now().Unix()
		for k, v := range g.replayMap {
			if v.expiresAt < now {
				delete(g.replayMap, k)
			}
		}
		if len(g.replayMap) >= maxInMemoryAuthCodeReplayEntries {
			for k := range g.replayMap {
				delete(g.replayMap, k)
				break
			}
		}
	}
	g.replayMap[authCodeID] = issuedTokenPair{
		accessTokenID:  accessTokenID,
		refreshTokenID: refreshTokenID,
		expiresAt:      expiresAt,
	}
}

func (g *AuthCodeGrant) revokeReplayedAuthCodeTokens(ctx context.Context, authCodeID string) {
	if tracker, ok := g.authCodes.(AuthCodeTokenTracker); ok {
		_ = tracker.RevokeTokensForAuthCode(ctx, authCodeID)
	}
	g.redeemMu.Lock()
	pair, ok := g.replayMap[authCodeID]
	g.redeemMu.Unlock()
	if !ok {
		return
	}
	if pair.accessTokenID != "" && g.deps.accessTokens != nil {
		_ = g.deps.accessTokens.RevokeAccessToken(ctx, pair.accessTokenID)
	}
	if pair.refreshTokenID != "" && g.refreshTokens != nil {
		_ = g.refreshTokens.RevokeRefreshToken(ctx, pair.refreshTokenID)
	}
}
