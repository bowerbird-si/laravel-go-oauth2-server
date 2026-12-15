package oauth2server

import (
	"errors"
	"net/http"
)

// AuthorizationServerMiddleware handles OAuth 2.0 access token requests and
// writes OAuth JSON errors on failure. When the token response succeeds, next
// is invoked if non-nil.
//
// PHP equivalent: League\OAuth2\Server\Middleware\AuthorizationServerMiddleware.
func AuthorizationServerMiddleware(server *AuthorizationServer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := server.RespondToAccessTokenRequest(r, w); err != nil {
				writeOAuthError(w, err)
				return
			}
			if next != nil {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// ResourceServerMiddleware authenticates incoming HTTP requests using server
// and attaches the verified AuthenticatedToken to the request context before
// calling next. On failure, it writes the OAuth JSON error response.
//
// PHP equivalent: League\OAuth2\Server\Middleware\ResourceServerMiddleware.
func ResourceServerMiddleware(server *ResourceServer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authedReq, _, err := server.ValidateAuthenticatedRequest(r)
			if err != nil {
				writeOAuthError(w, err)
				return
			}
			if next != nil {
				next.ServeHTTP(w, authedReq)
			}
		})
	}
}

// RequireScopesMiddleware checks that the AuthenticatedToken attached to the
// request context possesses all required scopes, returning 401 access_denied
// otherwise.
func RequireScopesMiddleware(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, ok := TokenFromContext(r.Context())
			if !ok || !tok.HasAllScopes(scopes...) {
				writeOAuthError(w, AccessDenied("Insufficient scope", "", nil))
				return
			}
			if next != nil {
				next.ServeHTTP(w, r)
			}
		})
	}
}

func writeOAuthError(w http.ResponseWriter, err error) {
	var se *ServerError
	if errors.As(err, &se) {
		_ = se.WriteHTTPResponse(w, false)
		return
	}
	_ = ServerFailure("An unexpected error occurred", err).WriteHTTPResponse(w, false)
}
