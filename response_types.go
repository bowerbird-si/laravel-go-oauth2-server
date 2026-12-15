package oauth2server

import (
	"encoding/json"
	"errors"
	"net/http"
)

// ResponseType renders an OAuth 2.0 HTTP response.
//
// PHP equivalent: League\OAuth2\Server\ResponseTypes\ResponseTypeInterface.
type ResponseType interface {
	SetPrivateKey(key *CryptKey)
	SetEncryptionKey(cipher Cipher)
	SetAccessToken(token AccessToken)
	SetRefreshToken(token RefreshToken)
	WriteHTTPResponse(w http.ResponseWriter) error
	Clone() ResponseType
}

type clockAwareResponse interface {
	SetClock(clock Clock)
}

type refreshTokenPayload struct {
	ClientID       string   `json:"client_id"`
	RefreshTokenID string   `json:"refresh_token_id"`
	AccessTokenID  string   `json:"access_token_id"`
	Scopes         []string `json:"scopes"`
	UserID         any      `json:"user_id"`
	ExpireTime     int64    `json:"expire_time"`
}

// BearerTokenResponse writes a standard RFC 6749 §5.1 JSON bearer token response.
//
// PHP equivalent: League\OAuth2\Server\ResponseTypes\BearerTokenResponse.
type BearerTokenResponse struct {
	privateKey   *CryptKey
	cipher       Cipher
	accessToken  AccessToken
	refreshToken RefreshToken
	clock        Clock

	// ExtraParams optionally supplies additional top-level JSON fields for the
	// token response (matching PHP BearerTokenResponse::getExtraParams). Standard
	// OAuth fields (token_type, expires_in, access_token, refresh_token) always
	// take precedence.
	ExtraParams func(token AccessToken) map[string]any
}

// NewBearerTokenResponse constructs a BearerTokenResponse.
func NewBearerTokenResponse() *BearerTokenResponse {
	return &BearerTokenResponse{}
}

// SetPrivateKey sets the private key used to sign the access token.
func (r *BearerTokenResponse) SetPrivateKey(key *CryptKey) { r.privateKey = key }

// SetEncryptionKey sets the cipher used to encrypt refresh tokens.
func (r *BearerTokenResponse) SetEncryptionKey(c Cipher) { r.cipher = c }

// SetAccessToken sets the access token to serialize.
func (r *BearerTokenResponse) SetAccessToken(t AccessToken) { r.accessToken = t }

// SetRefreshToken sets the optional refresh token to encrypt and serialize.
func (r *BearerTokenResponse) SetRefreshToken(t RefreshToken) { r.refreshToken = t }

// SetClock overrides the clock used to compute expires_in.
func (r *BearerTokenResponse) SetClock(clock Clock) { r.clock = clock }

// Clone returns a fresh copy preserving configuration hooks and keys but no issued tokens.
func (r *BearerTokenResponse) Clone() ResponseType {
	if r == nil {
		return NewBearerTokenResponse()
	}
	return &BearerTokenResponse{
		privateKey:  r.privateKey,
		cipher:      r.cipher,
		clock:       r.clock,
		ExtraParams: r.ExtraParams,
	}
}

// WriteHTTPResponse writes the HTTP 200 JSON bearer token response.
//
// PHP equivalent: BearerTokenResponse::generateHttpResponse.
func (r *BearerTokenResponse) WriteHTTPResponse(w http.ResponseWriter) error {
	if r.accessToken == nil {
		return errors.New("bearer token response missing access token")
	}
	if r.privateKey != nil {
		r.accessToken.SetPrivateKey(r.privateKey)
	}
	tokenStr, err := r.accessToken.TokenString()
	if err != nil {
		return err
	}

	now := nowFrom(r.clock)
	expiresIn := r.accessToken.Expiry().Unix() - now.Unix()

	params := make(map[string]any, 4)
	if r.ExtraParams != nil {
		for k, v := range r.ExtraParams(r.accessToken) {
			params[k] = v
		}
	}

	params["token_type"] = "Bearer"
	params["expires_in"] = expiresIn
	params["access_token"] = tokenStr

	if r.refreshToken != nil {
		if r.cipher == nil {
			return errors.New("encryption key not set when encrypting refresh token")
		}
		var userID any
		if uid := r.accessToken.UserIdentifier(); uid != "" {
			userID = uid
		}
		clientID := ""
		if r.accessToken.Client() != nil {
			clientID = r.accessToken.Client().Identifier()
		}
		payloadBytes, err := json.Marshal(refreshTokenPayload{
			ClientID:       clientID,
			RefreshTokenID: r.refreshToken.Identifier(),
			AccessTokenID:  r.accessToken.Identifier(),
			Scopes:         scopeIdentifiers(r.accessToken.Scopes()),
			UserID:         userID,
			ExpireTime:     r.refreshToken.Expiry().Unix(),
		})
		if err != nil {
			return err
		}
		encrypted, err := r.cipher.Encrypt(payloadBytes)
		if err != nil {
			return err
		}
		params["refresh_token"] = encrypted
	}

	body, err := json.Marshal(params)
	if err != nil {
		return err
	}

	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}

// RedirectResponse writes an HTTP 302 redirect response for authorization grants.
//
// PHP equivalent: League\OAuth2\Server\ResponseTypes\RedirectResponse.
type RedirectResponse struct {
	redirectURI string
}

// NewRedirectResponse constructs a RedirectResponse for uri.
func NewRedirectResponse(uri string) *RedirectResponse {
	return &RedirectResponse{redirectURI: uri}
}

// RedirectURI returns the redirect target URI.
func (r *RedirectResponse) RedirectURI() string { return r.redirectURI }

// SetRedirectURI sets the redirect target URI.
func (r *RedirectResponse) SetRedirectURI(uri string) { r.redirectURI = uri }

// SetPrivateKey is a no-op for RedirectResponse.
func (*RedirectResponse) SetPrivateKey(*CryptKey) {}

// SetEncryptionKey is a no-op for RedirectResponse.
func (*RedirectResponse) SetEncryptionKey(Cipher) {}

// SetAccessToken is a no-op for RedirectResponse.
func (*RedirectResponse) SetAccessToken(AccessToken) {}

// SetRefreshToken is a no-op for RedirectResponse.
func (*RedirectResponse) SetRefreshToken(RefreshToken) {}

// Clone returns a fresh RedirectResponse.
func (r *RedirectResponse) Clone() ResponseType { return &RedirectResponse{redirectURI: r.redirectURI} }

// WriteHTTPResponse writes an HTTP 302 redirect after verifying the target URI is safe.
func (r *RedirectResponse) WriteHTTPResponse(w http.ResponseWriter) error {
	if !isSafeRedirectTarget(r.redirectURI) {
		return ServerFailure("Refusing unsafe redirect URI", nil)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Location", r.redirectURI)
	w.WriteHeader(http.StatusFound)
	return nil
}

// DeviceCodeResponse writes an RFC 8628 §3.2 device authorization JSON response.
//
// PHP equivalent: League\OAuth2\Server\ResponseTypes\DeviceCodeResponse.
type DeviceCodeResponse struct {
	deviceCode                     DeviceCode
	includeVerificationURIComplete bool
	includeInterval                bool
	clock                          Clock

	// ExtraParams optionally supplies additional JSON fields for the device response.
	ExtraParams func(code DeviceCode) map[string]any
}

// NewDeviceCodeResponse constructs a DeviceCodeResponse.
func NewDeviceCodeResponse() *DeviceCodeResponse {
	return &DeviceCodeResponse{}
}

// SetDeviceCode sets the DeviceCode entity to serialize.
func (r *DeviceCodeResponse) SetDeviceCode(code DeviceCode) { r.deviceCode = code }

// IncludeVerificationURIComplete enables including verification_uri_complete.
func (r *DeviceCodeResponse) IncludeVerificationURIComplete() {
	r.includeVerificationURIComplete = true
}

// IncludeInterval enables including interval in the JSON response.
func (r *DeviceCodeResponse) IncludeInterval() {
	r.includeInterval = true
}

// SetClock overrides the clock used to compute expires_in.
func (r *DeviceCodeResponse) SetClock(clock Clock) { r.clock = clock }

// SetPrivateKey is a no-op for DeviceCodeResponse.
func (*DeviceCodeResponse) SetPrivateKey(*CryptKey) {}

// SetEncryptionKey is a no-op for DeviceCodeResponse.
func (*DeviceCodeResponse) SetEncryptionKey(Cipher) {}

// SetAccessToken is a no-op for DeviceCodeResponse.
func (*DeviceCodeResponse) SetAccessToken(AccessToken) {}

// SetRefreshToken is a no-op for DeviceCodeResponse.
func (*DeviceCodeResponse) SetRefreshToken(RefreshToken) {}

// Clone returns a fresh DeviceCodeResponse.
func (r *DeviceCodeResponse) Clone() ResponseType {
	return &DeviceCodeResponse{
		includeVerificationURIComplete: r.includeVerificationURIComplete,
		includeInterval:                r.includeInterval,
		clock:                          r.clock,
		ExtraParams:                    r.ExtraParams,
	}
}

// WriteHTTPResponse writes the HTTP 200 JSON device authorization response.
func (r *DeviceCodeResponse) WriteHTTPResponse(w http.ResponseWriter) error {
	if r.deviceCode == nil {
		return errors.New("device code response missing device code entity")
	}
	now := nowFrom(r.clock)
	expiresIn := r.deviceCode.Expiry().Unix() - now.Unix()

	params := make(map[string]any, 6)
	if r.ExtraParams != nil {
		for k, v := range r.ExtraParams(r.deviceCode) {
			params[k] = v
		}
	}
	params["device_code"] = r.deviceCode.Identifier()
	params["user_code"] = r.deviceCode.UserCode()
	params["verification_uri"] = r.deviceCode.VerificationURI()
	params["expires_in"] = expiresIn
	if r.includeVerificationURIComplete {
		params["verification_uri_complete"] = r.deviceCode.VerificationURIComplete()
	}
	if r.includeInterval {
		params["interval"] = r.deviceCode.Interval()
	}

	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(body)
	return err
}
