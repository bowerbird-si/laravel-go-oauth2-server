// Package laraveloauth2 integrates github.com/bowerbird-si/laravel-go-oauth2-server
// with Laravel for Go v0.3.0.
//
// Register [Package] with [New] in laravel.Options.Packages, supply your
// repository implementations and signing/encryption keys via OAUTH2_*
// environment variables or configure callbacks, and protect API routes with
// [ResourceServer] and [RequireScopes] middleware.
package laraveloauth2
