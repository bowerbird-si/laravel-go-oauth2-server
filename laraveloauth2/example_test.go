package laraveloauth2_test

import (
	"fmt"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	"github.com/bowerbird-si/laravel-go-oauth2-server/laraveloauth2"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func ExampleNew() {
	store := oauth2.NewMemoryStore()

	opts := laravel.Options{
		Packages: []laravel.Package{
			laraveloauth2.New(func(cfg *laraveloauth2.Config) {
				cfg.Clients = store
				cfg.Scopes = store
				cfg.AccessTokens = store
				cfg.RefreshTokens = store
				cfg.AuthCodes = store
				cfg.EnableAuthCode = true
				cfg.EnableClientCredentials = true
				cfg.EnableRefreshToken = true
			}),
		},
		Routes: laravel.Routes{
			Bare: func(r *routing.Router, _ *config.Config) {
				r.Post("/oauth/token", laraveloauth2.TokenHandler)
				r.Get("/api/me", func(req *web.Request) *web.Response {
					tok, _ := laraveloauth2.TokenFrom(req)
					return web.JSON(map[string]any{"sub": tok.UserID, "scopes": tok.Scopes})
				}).Middleware(
					laraveloauth2.ResourceServer{},
					laraveloauth2.RequireScopes{Scopes: []string{"read"}},
				)
			},
		},
	}

	fmt.Println(len(opts.Packages))
	// Output:
	// 1
}
