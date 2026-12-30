package laraveloauth2

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
	laravel "go.laravel.com"
	"go.laravel.com/web"
)

// Package installs OAuth 2.0 authorization and resource server services into
// a Laravel for Go v0.7.0 application.
type Package struct {
	configure []func(*Config)
}

var _ laravel.Package = (*Package)(nil)

// New constructs a [*Package]. Callbacks run in order after reading OAUTH2_*
// environment variables.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates configuration, constructs the configured AuthorizationServer
// and ResourceServer instances, registers them as application services, and
// configures DontFlash rules for sensitive OAuth fields.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laraveloauth2: package is nil; construct it with New")
	}

	cfg := DefaultConfig()
	if err := cfg.readFrom(app.Env()); err != nil {
		return fmt.Errorf("laraveloauth2: %w", err)
	}
	if err := app.Env().Err(); err != nil {
		return fmt.Errorf("laraveloauth2: %w", err)
	}
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}
	cfg.BasePath = cmp.Or(cfg.BasePath, app.Config().App.BasePath)

	svc, err := buildService(cfg)
	if err != nil {
		return fmt.Errorf("laraveloauth2: %w", err)
	}

	app.Services(svc)
	app.Errors(web.Errors{
		DontFlash: []string{
			"client_secret",
			"password",
			"code",
			"code_verifier",
			"refresh_token",
			"device_code",
			"access_token",
		},
	})
	return nil
}

type service struct {
	config         Config
	authServer     *oauth2.AuthorizationServer
	resourceServer *oauth2.ResourceServer
}

func buildService(cfg Config) (*service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	privKey, err := cfg.loadPrivateKey()
	if err != nil {
		return nil, err
	}
	pubKey, err := cfg.loadPublicKey(privKey)
	if err != nil {
		return nil, err
	}
	cipher, err := cfg.loadCipher()
	if err != nil {
		return nil, err
	}

	if cfg.EnableClientCredentials || cfg.EnableDeviceCode || cfg.EnablePassword || cfg.EnableImplicit || cfg.EnableAuthCode || cfg.EnableRefreshToken || len(cfg.ExtraGrants) > 0 {
		switch {
		case privKey == nil:
			return nil, errors.New("OAuth2 signing key required")
		case cipher == nil:
			return nil, errors.New("OAuth2 encryption key required")
		case cfg.Clients == nil || cfg.AccessTokens == nil || cfg.Scopes == nil:
			return nil, errors.New("OAuth2 Clients, AccessTokens and Scopes repositories required")
		}
	}
	if pubKey == nil || cfg.AccessTokens == nil {
		return nil, errors.New("OAuth2 public key and AccessTokens repository required")
	}
	svc := &service{config: cfg}

	// Build AuthorizationServer when signing key, cipher, and core repos are present.
	if privKey != nil && cipher != nil && cfg.Clients != nil && cfg.AccessTokens != nil && cfg.Scopes != nil {
		var opts []oauth2.ServerOption
		if cfg.DefaultScope != "" {
			opts = append(opts, oauth2.WithDefaultScope(cfg.DefaultScope))
		}
		opts = append(opts, oauth2.WithRevokeRefreshTokens(cfg.RevokeRefreshTokens))
		if cfg.Clock != nil {
			opts = append(opts, oauth2.WithClock(cfg.Clock))
		}
		if cfg.Emitter != nil {
			opts = append(opts, oauth2.WithEmitter(cfg.Emitter))
		}
		if cfg.ResponseType != nil {
			opts = append(opts, oauth2.WithResponseType(cfg.ResponseType))
		}
		if cfg.JWTAlgorithm != "" {
			opts = append(opts, oauth2.WithServerJWTAlgorithm(cfg.JWTAlgorithm))
		}
		if cfg.JWTKeyID != "" {
			opts = append(opts, oauth2.WithServerJWTKeyID(cfg.JWTKeyID))
		}

		srv, err := oauth2.NewAuthorizationServer(cfg.Clients, cfg.AccessTokens, cfg.Scopes, privKey, cipher, opts...)
		if err != nil {
			return nil, err
		}

		if err := enableConfiguredGrants(srv, cfg); err != nil {
			return nil, err
		}
		svc.authServer = srv
	}

	// Build ResourceServer when public key and access token repository are present.
	if pubKey != nil && cfg.AccessTokens != nil {
		var rOpts []oauth2.ResourceServerOption
		if cfg.AuthorizationValidator != nil {
			rOpts = append(rOpts, oauth2.WithAuthorizationValidator(cfg.AuthorizationValidator))
		} else {
			if cfg.Leeway > 0 {
				rOpts = append(rOpts, oauth2.WithResourceLeeway(cfg.Leeway))
			}
			if cfg.Clock != nil {
				rOpts = append(rOpts, oauth2.WithResourceClock(cfg.Clock))
			}
			if cfg.JWTAlgorithm != "" {
				rOpts = append(rOpts, oauth2.WithResourceAlgorithm(cfg.JWTAlgorithm))
			}
			rOpts = append(rOpts, oauth2.WithResourceRequireExpiration(cfg.RequireExpiration))
		}
		rs, err := oauth2.NewResourceServer(cfg.AccessTokens, pubKey, rOpts...)
		if err != nil {
			return nil, err
		}
		svc.resourceServer = rs
	}

	return svc, nil
}

func enableConfiguredGrants(srv *oauth2.AuthorizationServer, cfg Config) error {
	if cfg.EnableAuthCode {
		if cfg.AuthCodes == nil {
			return errors.New("AuthCodes repository is required when EnableAuthCode is true")
		}
		g, err := oauth2.NewAuthCodeGrant(
			cfg.AuthCodes,
			cfg.RefreshTokens,
			cfg.AuthCodeTTL,
			oauth2.WithAllowPlainCodeChallenge(cfg.AllowPlainPKCE),
			oauth2.WithRequireCodeChallengeForPublicClients(cfg.RequirePKCEForPublicClients),
		)
		if err != nil {
			return err
		}
		if err := g.SetRefreshTokenTTL(cfg.RefreshTokenTTL); err != nil {
			return err
		}
		if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	if cfg.EnableClientCredentials {
		if err := srv.EnableGrantType(oauth2.NewClientCredentialsGrant(), cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	if cfg.EnableRefreshToken {
		if cfg.RefreshTokens == nil {
			return errors.New("RefreshTokens repository is required when EnableRefreshToken is true")
		}
		g, err := oauth2.NewRefreshTokenGrant(cfg.RefreshTokens)
		if err != nil {
			return err
		}
		if err := g.SetRefreshTokenTTL(cfg.RefreshTokenTTL); err != nil {
			return err
		}
		if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	if cfg.EnableDeviceCode {
		if cfg.DeviceCodes == nil {
			return errors.New("DeviceCodes repository is required when EnableDeviceCode is true")
		}
		g, err := oauth2.NewDeviceCodeGrant(
			cfg.DeviceCodes,
			cfg.RefreshTokens,
			cfg.DeviceCodeTTL,
			cfg.DeviceVerificationURI,
			oauth2.WithDeviceRetryInterval(cfg.DeviceRetryInterval),
			oauth2.WithIncludeVerificationURIComplete(cfg.DeviceIncludeVerificationURIComplete),
			oauth2.WithIntervalVisibility(cfg.DeviceIntervalVisibility),
		)
		if err != nil {
			return err
		}
		if err := g.SetRefreshTokenTTL(cfg.RefreshTokenTTL); err != nil {
			return err
		}
		if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	if cfg.EnablePassword {
		if cfg.Users == nil || cfg.RefreshTokens == nil {
			return errors.New("repositories Users and RefreshTokens are required when EnablePassword is true")
		}
		g, err := oauth2.NewPasswordGrant(cfg.Users, cfg.RefreshTokens)
		if err != nil {
			return err
		}
		if err := g.SetRefreshTokenTTL(cfg.RefreshTokenTTL); err != nil {
			return err
		}
		if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	if cfg.EnableImplicit {
		g, err := oauth2.NewImplicitGrant(cfg.AccessTokenTTL)
		if err != nil {
			return err
		}
		if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
			return err
		}
	}

	for _, g := range cfg.ExtraGrants {
		if g != nil {
			if err := srv.EnableGrantType(g, cfg.AccessTokenTTL); err != nil {
				return err
			}
		}
	}
	return nil
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

// AuthorizationServerFrom returns the application's registered AuthorizationServer,
// or nil if only ResourceServer was configured.
func AuthorizationServerFrom(ctx context.Context) *oauth2.AuthorizationServer {
	return serviceFrom(ctx).authServer
}

// ResourceServerFrom returns the application's registered ResourceServer,
// or nil if no public key / access token repository was configured.
func ResourceServerFrom(ctx context.Context) *oauth2.ResourceServer {
	return serviceFrom(ctx).resourceServer
}

// ConfigFrom returns a copy of the application's validated OAuth 2.0 Config.
func ConfigFrom(ctx context.Context) Config {
	return serviceFrom(ctx).config
}

// TokenFrom retrieves the verified AuthenticatedToken attached to ctx by [ResourceServer].
func TokenFrom(ctx context.Context) (*oauth2.AuthenticatedToken, bool) {
	return oauth2.TokenFromContext(ctx)
}
