package oauth2server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const deviceUserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// DeviceCodeGrantOption configures a DeviceCodeGrant.
type DeviceCodeGrantOption func(*DeviceCodeGrant) error

// WithDeviceRetryInterval configures the RFC 8628 polling interval in seconds (default 5, range 1 to 300).
func WithDeviceRetryInterval(seconds int) DeviceCodeGrantOption {
	return func(g *DeviceCodeGrant) error {
		if seconds < 1 || seconds > 300 {
			return fmt.Errorf("%w: device retry interval must be between 1 and 300 seconds", ErrInvalidConfig)
		}
		g.retryInterval = seconds
		return nil
	}
}

// WithIncludeVerificationURIComplete includes verification_uri_complete in device responses.
func WithIncludeVerificationURIComplete(include bool) DeviceCodeGrantOption {
	return func(g *DeviceCodeGrant) error {
		g.includeVerificationURIComplete = include
		return nil
	}
}

// WithIntervalVisibility includes interval in device responses.
func WithIntervalVisibility(visible bool) DeviceCodeGrantOption {
	return func(g *DeviceCodeGrant) error {
		g.intervalVisibility = visible
		return nil
	}
}

// DeviceCodeGrant implements the OAuth 2.0 Device Authorization Grant (RFC 8628).
//
// PHP equivalent: League\OAuth2\Server\Grant\DeviceCodeGrant.
type DeviceCodeGrant struct {
	baseGrant
	deviceCodes                    DeviceCodeRepository
	deviceCodeTTL                  time.Duration
	verificationURI                string
	retryInterval                  int
	includeVerificationURIComplete bool
	intervalVisibility             bool
	pollMu                         sync.Mutex
}

// NewDeviceCodeGrant creates an RFC 8628 Device Authorization grant.
//
// PHP equivalent: new League\OAuth2\Server\Grant\DeviceCodeGrant($deviceCodeRepo, $refreshTokenRepo, $ttl, $verificationUri, $retryInterval).
func NewDeviceCodeGrant(
	deviceCodeRepo DeviceCodeRepository,
	refreshTokenRepo RefreshTokenRepository,
	deviceCodeTTL time.Duration,
	verificationURI string,
	opts ...DeviceCodeGrantOption,
) (*DeviceCodeGrant, error) {
	if deviceCodeRepo == nil {
		return nil, fmt.Errorf("%w: device code repository is required", ErrInvalidConfig)
	}
	if deviceCodeTTL <= 0 {
		return nil, fmt.Errorf("%w: device code TTL must be positive", ErrInvalidConfig)
	}
	if !isSafeRedirectTarget(verificationURI) {
		return nil, fmt.Errorf("%w: verification URI must be a valid absolute URI", ErrInvalidConfig)
	}
	g := &DeviceCodeGrant{
		baseGrant: baseGrant{
			refreshTokens:   refreshTokenRepo,
			refreshTokenTTL: DefaultRefreshTokenTTL,
		},
		deviceCodes:     deviceCodeRepo,
		deviceCodeTTL:   deviceCodeTTL,
		verificationURI: verificationURI,
		retryInterval:   DefaultDeviceRetryInterval,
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

// Identifier returns "urn:ietf:params:oauth:grant-type:device_code".
func (*DeviceCodeGrant) Identifier() string { return GrantTypeDeviceCode }

// SetVerificationURI updates the end-user verification URI.
func (g *DeviceCodeGrant) SetVerificationURI(uri string) error {
	if !isSafeRedirectTarget(uri) {
		return fmt.Errorf("%w: verification URI must be a valid absolute URI", ErrInvalidConfig)
	}
	g.verificationURI = uri
	return nil
}

// SetIntervalVisibility controls whether "interval" is emitted in DeviceCodeResponse.
func (g *DeviceCodeGrant) SetIntervalVisibility(visible bool) { g.intervalVisibility = visible }

// IntervalVisibility reports whether "interval" is emitted in DeviceCodeResponse.
func (g *DeviceCodeGrant) IntervalVisibility() bool { return g.intervalVisibility }

// SetIncludeVerificationURIComplete controls whether "verification_uri_complete" is emitted.
func (g *DeviceCodeGrant) SetIncludeVerificationURIComplete(include bool) {
	g.includeVerificationURIComplete = include
}

// CanRespondToDeviceAuthorizationRequest always returns true for DeviceCodeGrant.
func (*DeviceCodeGrant) CanRespondToDeviceAuthorizationRequest(*http.Request) bool { return true }

// CanRespondToAccessTokenRequest reports whether r has grant_type=urn:ietf:params:oauth:grant-type:device_code.
func (g *DeviceCodeGrant) CanRespondToAccessTokenRequest(r *http.Request) bool {
	return g.canRespondToGrantType(r, g.Identifier())
}

// RespondToDeviceAuthorizationRequest issues a new device_code and user_code pair.
func (g *DeviceCodeGrant) RespondToDeviceAuthorizationRequest(r *http.Request) (*DeviceCodeResponse, error) {
	ctx := r.Context()
	basicUser, _, _ := getBasicAuthCredentials(r)
	clientID, hasClientID, err := getRequestParam(r, "client_id", basicUser)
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

	scopeStr, _, err := getRequestParam(r, "scope", g.deps.defaultScope)
	if err != nil {
		return nil, err
	}
	scopes, err := g.validateScopes(ctx, splitScopes(scopeStr), "")
	if err != nil {
		return nil, err
	}

	deviceCode, err := g.issueDeviceCode(ctx, client, scopes)
	if err != nil {
		return nil, err
	}

	resp := NewDeviceCodeResponse()
	resp.SetClock(g.deps.clock)
	if g.includeVerificationURIComplete {
		resp.IncludeVerificationURIComplete()
	}
	if g.intervalVisibility {
		resp.IncludeInterval()
	}
	resp.SetDeviceCode(deviceCode)
	return resp, nil
}

// CompleteDeviceAuthorizationRequest records the end user's approval or denial
// for a pending device code.
func (g *DeviceCodeGrant) CompleteDeviceAuthorizationRequest(ctx context.Context, deviceCode, userID string, userApproved bool) error {
	g.pollMu.Lock()
	defer g.pollMu.Unlock()
	entity, err := g.deviceCodes.GetDeviceCode(ctx, deviceCode)
	if err != nil {
		return ServerFailure("Failed to retrieve device code", err)
	}
	if entity == nil {
		return InvalidRequest("device_code", "Device code does not exist", nil)
	}
	if userID == "" {
		return InvalidRequest("user_id", "User ID is required", nil)
	}
	entity.SetUserIdentifier(userID)
	entity.SetUserApproved(userApproved)
	if err := g.deviceCodes.PersistDeviceCode(ctx, entity); err != nil {
		return ServerFailure("Failed to persist device code", err)
	}
	return nil
}

// RespondToAccessTokenRequest handles device token polling, enforcing RFC 8628
// polling rate limits (slow_down), expiry, approval, and single-use revocation.
func (g *DeviceCodeGrant) RespondToAccessTokenRequest(
	r *http.Request,
	responseType ResponseType,
	accessTokenTTL time.Duration,
) (ResponseType, error) {
	ctx := r.Context()
	client, err := g.validateClient(r, g.Identifier())
	if err != nil {
		return nil, err
	}

	g.pollMu.Lock()
	entity, err := g.validateDeviceCode(r, client)
	if err != nil {
		g.pollMu.Unlock()
		return nil, err
	}

	if entity.UserIdentifier() == "" {
		now := g.now()
		interval := entity.Interval()
		if interval < g.retryInterval || interval > 300 {
			interval = g.retryInterval
		}
		tooSoon := g.deviceCodePolledTooSoon(entity.LastPolledAt(), interval, now)
		entity.SetLastPolledAt(now)
		if tooSoon {
			// RFC 8628 §3.5: increase minimum polling interval by 5 seconds on slow_down (capped at 300s).
			nextInterval := interval + 5
			if nextInterval > 300 {
				nextInterval = 300
			}
			entity.SetInterval(nextInterval)
		}
		if persistErr := g.deviceCodes.PersistDeviceCode(ctx, entity); persistErr != nil {
			g.pollMu.Unlock()
			return nil, ServerFailure("Failed to update device code poll timestamp", persistErr)
		}
		g.pollMu.Unlock()

		if tooSoon {
			return nil, SlowDown("", nil)
		}
		return nil, AuthorizationPending("", nil)
	}

	if !entity.UserApproved() {
		// Revoke denied device code so it cannot be polled further.
		err := g.deviceCodes.RevokeDeviceCode(ctx, entity.Identifier())
		g.pollMu.Unlock()
		if err != nil {
			return nil, ServerFailure("Failed to revoke device code", err)
		}
		return nil, AccessDenied("", "", nil)
	}

	// Atomically revoke before issuing tokens so concurrent polls cannot mint duplicates.
	used, err := g.deviceCodes.ConsumeDeviceCode(ctx, entity.Identifier())
	g.pollMu.Unlock()
	if err != nil {
		return nil, ServerFailure("Failed to revoke device code", err)
	}

	if used {
		return nil, InvalidRequest("device_code", "Device code has been revoked", nil)
	}
	finalScopes, err := g.deps.scopes.FinalizeScopes(ctx, entity.Scopes(), g.Identifier(), client, entity.UserIdentifier(), "")
	if err != nil {
		return nil, ServerFailure("Failed to finalize scopes", err)
	}

	accessToken, err := g.issueAccessToken(ctx, accessTokenTTL, client, entity.UserIdentifier(), finalScopes)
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

func (g *DeviceCodeGrant) validateDeviceCode(r *http.Request, client Client) (DeviceCode, error) {
	ctx := r.Context()
	deviceCode, hasCode, err := getRequestParam(r, "device_code", "")
	if err != nil {
		return nil, err
	}
	if !hasCode {
		return nil, InvalidRequest("device_code", "", nil)
	}

	entity, err := g.deviceCodes.GetDeviceCode(ctx, deviceCode)
	if err != nil {
		return nil, ServerFailure("Failed to retrieve device code", err)
	}
	if entity == nil {
		g.emit(NewRequestEvent(EventUserAuthenticationFailed, r))
		return nil, InvalidGrant("")
	}

	if g.now().Unix() > entity.Expiry().Unix() {
		return nil, ExpiredToken("device_code", nil)
	}

	revoked, err := g.deviceCodes.IsDeviceCodeRevoked(ctx, deviceCode)
	if err != nil {
		return nil, ServerFailure("Failed to check device code revocation", err)
	}
	if revoked {
		return nil, InvalidRequest("device_code", "Device code has been revoked", nil)
	}

	if entity.Client() == nil || entity.Client().Identifier() != client.Identifier() {
		return nil, InvalidRequest("device_code", "Device code was not issued to this client", nil)
	}

	return entity, nil
}

func (g *DeviceCodeGrant) deviceCodePolledTooSoon(lastPoll *time.Time, interval int, now time.Time) bool {
	if lastPoll == nil {
		return false
	}
	return lastPoll.Unix()+int64(interval) > now.Unix()
}

func (g *DeviceCodeGrant) issueDeviceCode(ctx context.Context, client Client, scopes []Scope) (DeviceCode, error) {
	maxTTL := g.deps.maxDeviceCodeTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxDeviceCodeTTL
	}
	if g.deviceCodeTTL <= 0 || g.deviceCodeTTL > maxTTL {
		return nil, ServerFailure("Invalid device code TTL", ErrInvalidConfig)
	}
	dc, err := g.deviceCodes.NewDeviceCode(ctx)
	if err != nil {
		return nil, ServerFailure("Failed to create device code", err)
	}
	if dc == nil {
		return nil, ServerFailure("Device code repository returned nil entity", nil)
	}
	dc.SetExpiry(g.now().Add(g.deviceCodeTTL))
	dc.SetClient(client)
	dc.SetVerificationURI(g.verificationURI)
	dc.SetInterval(g.retryInterval)
	for _, s := range scopes {
		dc.AddScope(s)
	}

	for attempt := 0; attempt < maxRandomTokenGenerationAttempts; attempt++ {
		id, err := generateUniqueIdentifier(40)
		if err != nil {
			return nil, err
		}
		userCode, err := generateDeviceUserCode(8)
		if err != nil {
			return nil, err
		}
		dc.SetIdentifier(id)
		dc.SetUserCode(userCode)
		err = g.deviceCodes.PersistDeviceCode(ctx, dc)
		if err == nil {
			return dc, nil
		}
		if !errors.Is(err, ErrUniqueTokenIdentifier) {
			return nil, ServerFailure("Failed to persist device code", err)
		}
	}
	return nil, ErrUniqueTokenIdentifier
}

func generateDeviceUserCode(length int) (string, error) {
	if length < 1 {
		return "", ServerFailure("User code length must be positive", nil)
	}
	alphabetLen := big.NewInt(int64(len(deviceUserCodeAlphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, alphabetLen)
		if err != nil {
			return "", ServerFailure("Could not generate a random string", err)
		}
		out[i] = deviceUserCodeAlphabet[n.Int64()]
	}
	return string(out), nil
}
