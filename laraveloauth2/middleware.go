package laraveloauth2

import (
	"bytes"
	"errors"
	"net/http"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"go.laravel.com/web"
)

// ResourceServer is a Laravel for Go middleware that authenticates incoming
// Bearer JWTs using the application's ResourceServer (or an explicit Server)
// and attaches the verified AuthenticatedToken to the request context.
//
// PHP equivalent: League\OAuth2\Server\Middleware\ResourceServerMiddleware.
type ResourceServer struct {
	// Server overrides the application's registered ResourceServer when non-nil.
	Server *oauth2.ResourceServer
}

// Handle implements web.Middleware.
func (m ResourceServer) Handle(r *web.Request, next web.Next) *web.Response {
	rs := m.Server
	if rs == nil {
		rs = ResourceServerFrom(r)
	}
	if rs == nil {
		return WriteServerError(oauth2.ServerFailure("ResourceServer is not configured", oauth2.ErrInvalidConfig))
	}
	authedReq, _, err := rs.ValidateAuthenticatedRequest(r.Request)
	if err != nil {
		return WriteServerError(err)
	}
	return next(r.WithContext(authedReq.Context()))
}

// RequireScopes enforces that the authenticated OAuth 2.0 token carries all
// listed scopes, returning HTTP 401 access_denied otherwise.
type RequireScopes struct {
	Scopes []string
}

// Handle implements web.Middleware.
func (m RequireScopes) Handle(r *web.Request, next web.Next) *web.Response {
	tok, ok := TokenFrom(r)
	if !ok || !tok.HasAllScopes(m.Scopes...) {
		return WriteServerError(oauth2.AccessDenied("Insufficient scope", "", nil))
	}
	return next(r)
}

// RequireAnyScope enforces that the authenticated OAuth 2.0 token carries at
// least one of the listed scopes, returning HTTP 401 access_denied otherwise.
type RequireAnyScope struct {
	Scopes []string
}

// Handle implements web.Middleware.
func (m RequireAnyScope) Handle(r *web.Request, next web.Next) *web.Response {
	tok, ok := TokenFrom(r)
	if !ok || !tok.HasAnyScope(m.Scopes...) {
		return WriteServerError(oauth2.AccessDenied("Insufficient scope", "", nil))
	}
	return next(r)
}

// TokenHandler handles POST /oauth/token requests using the application's
// registered AuthorizationServer.
//
// PHP equivalent: League\OAuth2\Server\Middleware\AuthorizationServerMiddleware.
func TokenHandler(r *web.Request) *web.Response {
	srv := AuthorizationServerFrom(r)
	if srv == nil {
		return WriteServerError(oauth2.ServerFailure("AuthorizationServer is not configured", oauth2.ErrInvalidConfig))
	}
	rec := newResponseBuffer()
	if err := srv.RespondToAccessTokenRequest(r.Request, rec); err != nil {
		return WriteServerError(err)
	}
	return rec.toWebResponse()
}

// DeviceAuthorizationHandler handles POST /oauth/device requests using the
// application's registered AuthorizationServer.
func DeviceAuthorizationHandler(r *web.Request) *web.Response {
	srv := AuthorizationServerFrom(r)
	if srv == nil {
		return WriteServerError(oauth2.ServerFailure("AuthorizationServer is not configured", oauth2.ErrInvalidConfig))
	}
	rec := newResponseBuffer()
	if err := srv.RespondToDeviceAuthorizationRequest(r.Request, rec); err != nil {
		return WriteServerError(err)
	}
	return rec.toWebResponse()
}

// CompleteAuthorization completes an approved or denied AuthorizationRequest
// and returns the resulting redirect or error *web.Response.
func CompleteAuthorization(r *web.Request, authReq *oauth2.AuthorizationRequest) *web.Response {
	srv := AuthorizationServerFrom(r)
	if srv == nil {
		return WriteServerError(oauth2.ServerFailure("AuthorizationServer is not configured", oauth2.ErrInvalidConfig))
	}
	rec := newResponseBuffer()
	if err := srv.CompleteAuthorizationRequest(r, authReq, rec); err != nil {
		return WriteServerError(err)
	}
	return rec.toWebResponse()
}

// WriteServerError renders an OAuth 2.0 ServerError (or unexpected error) into
// a *web.Response with exact OAuth headers, status code, and JSON or redirect body.
func WriteServerError(err error) *web.Response {
	rec := newResponseBuffer()
	var se *oauth2.ServerError
	if errors.As(err, &se) {
		_ = se.WriteHTTPResponse(rec, false)
		return rec.toWebResponse()
	}
	_ = oauth2.ServerFailure("An unexpected error occurred", err).WriteHTTPResponse(rec, false)
	return rec.toWebResponse()
}

type responseBuffer struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newResponseBuffer() *responseBuffer {
	return &responseBuffer{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (b *responseBuffer) Header() http.Header         { return b.header }
func (b *responseBuffer) WriteHeader(code int)        { b.status = code }
func (b *responseBuffer) Write(p []byte) (int, error) { return b.body.Write(p) }

func (b *responseBuffer) toWebResponse() *web.Response {
	return &web.Response{
		Status: b.status,
		Header: b.header.Clone(),
		Body:   bytes.Clone(b.body.Bytes()),
	}
}
