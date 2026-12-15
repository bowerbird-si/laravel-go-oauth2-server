package oauth2server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	oauth2 "github.com/bowerbird-si/laravel-go-oauth2-server"
)

const conformanceDir = "testdata/conformance"

type keysFile struct {
	RSA2048PrivatePEM          string `json:"rsa2048_private_pem"`
	RSA2048PublicPEM           string `json:"rsa2048_public_pem"`
	RSA2048EncryptedPrivatePEM string `json:"rsa2048_encrypted_private_pem"`
	RSA2048Passphrase          string `json:"rsa2048_passphrase"`
	RSA2048OtherPrivatePEM     string `json:"rsa2048_other_private_pem"`
	RSA2048OtherPublicPEM      string `json:"rsa2048_other_public_pem"`
	RSA1024WeakPrivatePEM      string `json:"rsa1024_weak_private_pem"`
	DefuseKeyASCII             string `json:"defuse_key_ascii"`
	DefusePassword             string `json:"defuse_password"`
	Vectors                    map[string]struct {
		CiphertextKey      string `json:"ciphertext_key"`
		CiphertextPassword string `json:"ciphertext_password"`
	} `json:"vectors"`
}

func readJSONFixture[T any](t *testing.T, relPath string) T {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(conformanceDir, relPath))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", relPath, err)
	}
	return out
}

func loadConformanceKeys(t *testing.T) keysFile {
	t.Helper()
	return readJSONFixture[keysFile](t, "cases/keys.json")
}

func TestConformanceManifestCount(t *testing.T) {
	t.Parallel()
	m := readJSONFixture[struct {
		TotalCases int            `json:"total_cases"`
		Files      map[string]int `json:"files"`
	}](t, "fixtures/manifest.json")
	if m.TotalCases != 125 {
		t.Fatalf("expected 125 conformance fixtures, got %d", m.TotalCases)
	}
}

func TestConformanceCrypto(t *testing.T) {
	t.Parallel()
	keys := loadConformanceKeys(t)
	type cryptoFile struct {
		Cases []map[string]any `json:"cases"`
	}
	fix := readJSONFixture[cryptoFile](t, "fixtures/crypto.json")
	if len(fix.Cases) != 6 {
		t.Fatalf("expected 6 crypto cases, got %d", len(fix.Cases))
	}

	defuseKey, err := oauth2.ParseDefuseKey(keys.DefuseKeyASCII)
	if err != nil {
		t.Fatalf("parse defuse key: %v", err)
	}
	defusePass, err := oauth2.NewEncryptionKeyFromPassword(keys.DefusePassword)
	if err != nil {
		t.Fatalf("new defuse password key: %v", err)
	}
	privKey, err := oauth2.NewCryptKey(keys.RSA2048PrivatePEM)
	if err != nil {
		t.Fatalf("load rsa2048 private key: %v", err)
	}
	pubKey, err := oauth2.NewCryptKey(keys.RSA2048PublicPEM)
	if err != nil {
		t.Fatalf("load rsa2048 public key: %v", err)
	}

	for _, c := range fix.Cases {
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			switch id {
			case "crypto-defuse-key-decrypt-vector":
				k, err := oauth2.ParseDefuseKey(c["key_ascii"].(string))
				if err != nil {
					t.Fatalf("ParseDefuseKey: %v", err)
				}
				plain, err := k.Decrypt(c["ciphertext"].(string))
				if err != nil {
					t.Fatalf("Decrypt PHP Defuse key vector: %v", err)
				}
				if string(plain) != c["decrypted_plaintext"].(string) {
					t.Fatalf("got %q, want %q", plain, c["decrypted_plaintext"])
				}

			case "crypto-defuse-password-decrypt-vector":
				k, err := oauth2.NewEncryptionKeyFromPassword(c["password"].(string))
				if err != nil {
					t.Fatalf("NewEncryptionKeyFromPassword: %v", err)
				}
				plain, err := k.Decrypt(c["ciphertext"].(string))
				if err != nil {
					t.Fatalf("Decrypt PHP Defuse password vector: %v", err)
				}
				if string(plain) != c["decrypted_plaintext"].(string) {
					t.Fatalf("got %q, want %q", plain, c["decrypted_plaintext"])
				}

			case "crypto-defuse-key-roundtrip":
				wantPlain := c["decrypted"].(string)
				ct, err := defuseKey.Encrypt([]byte(wantPlain))
				if err != nil {
					t.Fatalf("Encrypt: %v", err)
				}
				if !strings.HasPrefix(ct, c["header_hex"].(string)) {
					t.Fatalf("header mismatch: %s", ct[:8])
				}
				if len(ct) != int(c["hex_length"].(float64)) {
					t.Fatalf("hex length got %d, want %d", len(ct), int(c["hex_length"].(float64)))
				}
				got, err := defuseKey.Decrypt(ct)
				if err != nil || string(got) != wantPlain {
					t.Fatalf("roundtrip mismatch: got %q err=%v", got, err)
				}
				_ = defusePass

			case "crypto-defuse-tampered-rejected":
				ct, _ := defuseKey.Encrypt([]byte("tamper-check"))
				tampered := ct[:len(ct)-2] + "ff"
				if tampered == ct {
					tampered = ct[:len(ct)-2] + "00"
				}
				if _, err := defuseKey.Decrypt(tampered); err == nil {
					t.Fatal("expected tampered ciphertext rejected")
				}

			case "crypto-cryptkey-load":
				if !privKey.IsPrivate() || !pubKey.IsPublic() {
					t.Fatal("expected plain private and public keys loaded")
				}
				encKey, err := oauth2.NewCryptKey(keys.RSA2048EncryptedPrivatePEM, oauth2.WithPassphrase(keys.RSA2048Passphrase))
				if err != nil || !encKey.IsPrivate() {
					t.Fatalf("expected encrypted private key loaded: %v", err)
				}
				if _, err := oauth2.NewCryptKey("invalid-key-content"); err == nil {
					t.Fatal("expected invalid key rejected")
				}
				if _, err := oauth2.NewCryptKey(keys.RSA1024WeakPrivatePEM); err == nil {
					t.Fatal("expected weak 1024-bit RSA key rejected")
				}

			case "crypto-rs256-deterministic-jwt":
				claims, err := oauth2.VerifyAccessToken(
					c["jwt"].(string),
					pubKey,
					oauth2.WithVerifyClock(func() time.Time { return time.Unix(1767225600, 0).UTC() }),
				)
				if err != nil {
					t.Fatalf("verify PHP deterministic JWT: %v", err)
				}
				wantClaims := c["decoded"].(map[string]any)["claims"].(map[string]any)
				if claims.TokenID != wantClaims["jti"].(string) ||
					claims.ClientID != wantClaims["aud"].(string) ||
					claims.Subject != wantClaims["sub"].(string) {
					t.Fatalf("claims mismatch: %+v", claims)
				}

			default:
				t.Fatalf("unhandled crypto case %q", id)
			}
		})
	}
}

func TestConformanceValidators(t *testing.T) {
	t.Parallel()
	type valCase struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		Allowed   any    `json:"allowed"`
		Candidate string `json:"candidate"`
		Method    string `json:"method"`
		Verifier  string `json:"verifier"`
		Challenge string `json:"challenge"`
		Valid     bool   `json:"valid"`
	}
	type valFile struct {
		Cases []valCase `json:"cases"`
	}
	fix := readJSONFixture[valFile](t, "fixtures/validators.json")
	if len(fix.Cases) != 21 {
		t.Fatalf("expected 21 validator cases, got %d", len(fix.Cases))
	}

	for _, c := range fix.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Kind {
			case "redirect_uri":
				var allowed []string
				switch v := c.Allowed.(type) {
				case string:
					allowed = []string{v}
				case []any:
					for _, item := range v {
						allowed = append(allowed, item.(string))
					}
				}
				got := oauth2.NewRedirectURIValidator(allowed).ValidateRedirectURI(c.Candidate)
				if got != c.Valid {
					t.Fatalf("ValidateRedirectURI(%q) = %v, want %v", c.Candidate, got, c.Valid)
				}
			case "pkce":
				var verifier oauth2.CodeChallengeVerifier
				switch c.Method {
				case "S256":
					verifier = oauth2.S256Verifier{}
				case "plain":
					verifier = oauth2.PlainVerifier{}
				default:
					t.Fatalf("unknown PKCE method %q", c.Method)
				}
				got := verifier.VerifyCodeChallenge(c.Verifier, c.Challenge)
				if got != c.Valid {
					t.Fatalf("PKCE %s verify = %v, want %v", c.Method, got, c.Valid)
				}
			default:
				t.Fatalf("unknown validator kind %q", c.Kind)
			}
		})
	}
}

func TestConformanceErrorsAndResponses(t *testing.T) {
	t.Parallel()
	type errCaseInput struct {
		ID          string  `json:"id"`
		Factory     string  `json:"factory"`
		Args        []any   `json:"args"`
		AuthHeader  *string `json:"auth_header"`
		UseFragment bool    `json:"use_fragment"`
	}
	type errCasesFile struct {
		ExceptionCases []errCaseInput `json:"exception_cases"`
	}
	type errFixCase struct {
		ID               string            `json:"id"`
		ErrorType        string            `json:"error_type"`
		Code             int               `json:"code"`
		HTTPStatusMethod int               `json:"http_status_method"`
		ResponseStatus   int               `json:"response_status"`
		HasRedirect      bool              `json:"has_redirect"`
		Hint             *string           `json:"hint"`
		Payload          map[string]string `json:"payload"`
		Headers          map[string]string `json:"headers"`
		BodyJSON         map[string]string `json:"body_json"`
		Location         *string           `json:"location"`
	}
	type errFixFile struct {
		Cases []errFixCase `json:"cases"`
	}

	inputs := readJSONFixture[errCasesFile](t, "cases/errors-and-responses.json")
	fix := readJSONFixture[errFixFile](t, "fixtures/errors-and-responses.json")
	if len(fix.Cases) != 23 {
		t.Fatalf("expected 23 error/response cases, got %d", len(fix.Cases))
	}

	inByID := make(map[string]errCaseInput, len(inputs.ExceptionCases))
	for _, in := range inputs.ExceptionCases {
		inByID[in.ID] = in
	}

	strArg := func(args []any, i int) string {
		if i >= len(args) || args[i] == nil {
			return ""
		}
		return args[i].(string)
	}

	for _, want := range fix.Cases {
		in := inByID[want.ID]
		t.Run(want.ID, func(t *testing.T) {
			var se *oauth2.ServerError
			switch in.Factory {
			case "unsupportedGrantType":
				se = oauth2.UnsupportedGrantType()
			case "invalidRequest":
				se = oauth2.InvalidRequest(strArg(in.Args, 0), strArg(in.Args, 1), nil)
			case "invalidClient":
				req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
				if in.AuthHeader != nil {
					req.Header.Set("Authorization", *in.AuthHeader)
				}
				se = oauth2.InvalidClient(req)
			case "invalidScope":
				se = oauth2.InvalidScope(strArg(in.Args, 0), strArg(in.Args, 1))
			case "invalidCredentials":
				se = oauth2.InvalidCredentials()
			case "serverError":
				se = oauth2.ServerFailure(strArg(in.Args, 0), nil)
			case "invalidRefreshToken":
				se = oauth2.InvalidRefreshToken(strArg(in.Args, 0), nil)
			case "accessDenied":
				se = oauth2.AccessDenied(strArg(in.Args, 0), strArg(in.Args, 1), nil)
			case "invalidGrant":
				se = oauth2.InvalidGrant(strArg(in.Args, 0))
			case "expiredToken":
				se = oauth2.ExpiredToken(strArg(in.Args, 0), nil)
			case "authorizationPending":
				se = oauth2.AuthorizationPending(strArg(in.Args, 0), nil)
			case "slowDown":
				se = oauth2.SlowDown(strArg(in.Args, 0), nil)
			case "unauthorizedClient":
				se = oauth2.UnauthorizedClient(strArg(in.Args, 0))
			default:
				t.Fatalf("unknown factory %q", in.Factory)
			}

			if se.ErrorType != want.ErrorType {
				t.Errorf("ErrorType = %q, want %q", se.ErrorType, want.ErrorType)
			}
			if se.Code != want.Code {
				t.Errorf("Code = %d, want %d", se.Code, want.Code)
			}
			if se.HTTPStatusCode != want.HTTPStatusMethod {
				t.Errorf("HTTPStatusCode = %d, want %d", se.HTTPStatusCode, want.HTTPStatusMethod)
			}
			if se.HasRedirect() != want.HasRedirect {
				t.Errorf("HasRedirect = %v, want %v", se.HasRedirect(), want.HasRedirect)
			}
			if !reflect.DeepEqual(se.Payload(), want.Payload) {
				t.Errorf("Payload = %#v, want %#v", se.Payload(), want.Payload)
			}

			rec := httptest.NewRecorder()
			if err := se.WriteHTTPResponse(rec, in.UseFragment); err != nil {
				t.Fatalf("WriteHTTPResponse: %v", err)
			}
			if rec.Code != want.ResponseStatus {
				t.Errorf("HTTP status = %d, want %d", rec.Code, want.ResponseStatus)
			}

			for k, v := range want.Headers {
				if strings.EqualFold(k, "location") {
					continue
				}
				if got := rec.Header().Get(k); got != v {
					t.Errorf("header %q = %q, want %q", k, got, v)
				}
			}

			if want.HasRedirect && want.Location != nil {
				gotLoc := rec.Header().Get("Location")
				if gotLoc != *want.Location {
					t.Errorf("Location = %q, want %q", gotLoc, *want.Location)
				}
			} else if want.BodyJSON != nil {
				var gotBody map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &gotBody); err != nil {
					t.Fatalf("unmarshal error body: %v (%s)", err, rec.Body.String())
				}
				if !reflect.DeepEqual(gotBody, want.BodyJSON) {
					t.Errorf("body = %#v, want %#v", gotBody, want.BodyJSON)
				}
			}
		})
	}
}

func newConformanceStore() *oauth2.MemoryStore {
	s := oauth2.NewMemoryStore()
	for _, sc := range []string{"read", "write", "admin"} {
		s.AddScope(sc)
	}
	s.AddClient(&oauth2.ClientEntity{
		ID:           "client-confidential",
		ClientName:   "Confidential App",
		Redirects:    []string{"https://app.example.test/callback"},
		Confidential: true,
	}, "secret-confidential")
	s.AddClient(&oauth2.ClientEntity{
		ID:           "client-public",
		ClientName:   "Public App",
		Redirects:    []string{"https://app.example.test/callback"},
		Confidential: false,
	}, "")
	s.AddClient(&oauth2.ClientEntity{
		ID:           "client-multi-redirect",
		ClientName:   "Multi Redirect App",
		Redirects:    []string{"https://app.example.test/callback", "https://app.example.test/alt"},
		Confidential: true,
	}, "secret-multi")
	s.AddClient(&oauth2.ClientEntity{
		ID:            "client-cc-only",
		ClientName:    "Client Credentials Only",
		Redirects:     []string{"https://app.example.test/callback"},
		Confidential:  true,
		AllowedGrants: []string{oauth2.GrantTypeClientCredentials},
	}, "secret-cc-only")
	s.AddClient(&oauth2.ClientEntity{
		ID:           "client-other",
		ClientName:   "Other App",
		Redirects:    []string{"https://other.example.test/callback"},
		Confidential: true,
	}, "secret-other")
	s.AddUser("jane@example.test", "synthetic-user-password", "user-42")
	return s
}

func TestConformanceGrants(t *testing.T) {
	t.Parallel()
	keys := loadConformanceKeys(t)
	privKey, _ := oauth2.NewCryptKey(keys.RSA2048PrivatePEM)
	pubKey, _ := oauth2.NewCryptKey(keys.RSA2048PublicPEM)
	defuseKey, _ := oauth2.ParseDefuseKey(keys.DefuseKeyASCII)
	defusePass, _ := oauth2.NewEncryptionKeyFromPassword(keys.DefusePassword)

	type grantCasesFile struct {
		AuthorizeCases  []map[string]any `json:"authorize_cases"`
		TokenCases      []map[string]any `json:"token_cases"`
		DeviceCodeCases []map[string]any `json:"device_code_cases"`
	}
	type grantFixFile struct {
		Cases []map[string]any `json:"cases"`
	}
	inputs := readJSONFixture[grantCasesFile](t, "cases/grants.json")
	fix := readJSONFixture[grantFixFile](t, "fixtures/grants.json")
	if len(fix.Cases) != 61 {
		t.Fatalf("expected 61 grant cases, got %d", len(fix.Cases))
	}

	inByID := make(map[string]map[string]any, 61)
	for _, c := range inputs.AuthorizeCases {
		inByID[c["id"].(string)] = c
	}
	for _, c := range inputs.TokenCases {
		inByID[c["id"].(string)] = c
	}
	for _, c := range inputs.DeviceCodeCases {
		inByID[c["id"].(string)] = c
	}

	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	buildServer := func(in map[string]any) (*oauth2.AuthorizationServer, *oauth2.MemoryStore, *[]string, oauth2.Cipher) {
		store := newConformanceStore()
		if rawRev, ok := in["revoked_auth_codes"].([]any); ok {
			for _, id := range rawRev {
				_ = store.RevokeAuthCode(context.Background(), id.(string))
			}
		}
		if rawRev, ok := in["revoked_refresh_tokens"].([]any); ok {
			for _, id := range rawRev {
				_ = store.RevokeRefreshToken(context.Background(), id.(string))
			}
		}
		var cipher oauth2.Cipher = defuseKey
		if mode, ok := in["encryption_mode"].(string); ok && mode == "password" {
			cipher = defusePass
		}

		emitter := oauth2.NewEventEmitter()
		var events []string
		for _, name := range []string{
			oauth2.EventClientAuthenticationFailed,
			oauth2.EventUserAuthenticationFailed,
			oauth2.EventRefreshTokenClientFailed,
			oauth2.EventRefreshTokenIssued,
			oauth2.EventAccessTokenIssued,
		} {
			emitter.AddListener(name, func(ev oauth2.Event) {
				events = append(events, ev.Name())
			})
		}

		var opts []oauth2.ServerOption
		opts = append(opts, oauth2.WithClock(func() time.Time { return fixedNow }), oauth2.WithEmitter(emitter))
		if ds, ok := in["default_scope"].(string); ok && ds != "" {
			opts = append(opts, oauth2.WithDefaultScope(ds))
		}
		if rr, ok := in["revoke_refresh_tokens"].(bool); ok {
			opts = append(opts, oauth2.WithRevokeRefreshTokens(rr))
		}

		srv, err := oauth2.NewAuthorizationServer(store, store, store, privKey, cipher, opts...)
		if err != nil {
			t.Fatalf("NewAuthorizationServer: %v", err)
		}

		// Enable plain PKCE for PHP parity fixture verification (explicit opt-in switch).
		acOpts := []oauth2.AuthCodeGrantOption{oauth2.WithAllowPlainCodeChallenge(true)}
		if dis, ok := in["disable_require_pkce_for_public"].(bool); ok && dis {
			acOpts = append(acOpts, oauth2.WithRequireCodeChallengeForPublicClients(false))
		}
		acGrant, _ := oauth2.NewAuthCodeGrant(store, store, 10*time.Minute, acOpts...)
		_ = srv.EnableGrantType(acGrant, time.Hour)

		_ = srv.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)

		rtGrant, _ := oauth2.NewRefreshTokenGrant(store)
		_ = srv.EnableGrantType(rtGrant, time.Hour)

		pwGrant, _ := oauth2.NewPasswordGrant(store, store)
		_ = srv.EnableGrantType(pwGrant, time.Hour)

		delim := "#"
		if d, ok := in["query_delimiter"].(string); ok && d != "" {
			delim = d
		}
		impGrant, _ := oauth2.NewImplicitGrant(time.Hour, oauth2.WithQueryDelimiter(delim))
		_ = srv.EnableGrantType(impGrant, time.Hour)

		var dcOpts []oauth2.DeviceCodeGrantOption
		if v, ok := in["include_interval"].(bool); ok && v {
			dcOpts = append(dcOpts, oauth2.WithIntervalVisibility(true))
		}
		if v, ok := in["include_verification_uri_complete"].(bool); ok && v {
			dcOpts = append(dcOpts, oauth2.WithIncludeVerificationURIComplete(true))
		}
		dcGrant, _ := oauth2.NewDeviceCodeGrant(store, store, 10*time.Minute, "https://auth.example.test/device", dcOpts...)
		_ = srv.EnableGrantType(dcGrant, time.Hour)

		return srv, store, &events, cipher
	}

	for _, want := range fix.Cases {
		id := want["id"].(string)
		kind := want["kind"].(string)
		in := inByID[id]
		t.Run(id, func(t *testing.T) {
			srv, store, events, cipher := buildServer(in)
			switch kind {
			case "authorize":
				q := url.Values{}
				if qm, ok := in["query"].(map[string]any); ok {
					for k, v := range qm {
						q.Set(k, v.(string))
					}
				}
				req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
				rec := httptest.NewRecorder()
				authReq, err := srv.ValidateAuthorizationRequest(req)
				if err == nil {
					if uid, ok := in["user_id"].(string); ok && uid != "" {
						authReq.User = oauth2.UserEntity{ID: uid}
					}
					if app, ok := in["approve"].(bool); ok {
						authReq.AuthorizationApproved = app
					}
					err = srv.CompleteAuthorizationRequest(context.Background(), authReq, rec)
				}
				if err != nil {
					var se *oauth2.ServerError
					if !errors.As(err, &se) {
						t.Fatalf("unexpected non-ServerError: %v", err)
					}
					if se.ErrorType != want["error_type"].(string) {
						t.Errorf("error_type = %q, want %q", se.ErrorType, want["error_type"])
					}
					useFrag := in["grant"] == "implicit" && in["query_delimiter"] != "?"
					_ = se.WriteHTTPResponse(rec, useFrag)
					if rec.Code != int(want["status"].(float64)) {
						t.Errorf("status = %d, want %d", rec.Code, int(want["status"].(float64)))
					}
					if wantBody, ok := want["body_json"].(map[string]any); ok {
						var gotBody map[string]any
						_ = json.Unmarshal(rec.Body.Bytes(), &gotBody)
						if gotBody["error"] != wantBody["error"] || gotBody["error_description"] != wantBody["error_description"] {
							t.Errorf("body = %#v, want %#v", gotBody, wantBody)
						}
						if wantHint, ok := wantBody["hint"].(string); ok {
							if gotBody["hint"] != wantHint {
								t.Errorf("hint = %q, want %q", gotBody["hint"], wantHint)
							}
						}
					}
					checkEvents(t, *events, want["events"])
					return
				}

				if rec.Code != int(want["status"].(float64)) {
					t.Fatalf("status = %d, want %d", rec.Code, int(want["status"].(float64)))
				}
				loc, err := url.Parse(rec.Header().Get("Location"))
				if err != nil {
					t.Fatalf("parse location: %v", err)
				}
				if wantBase, ok := want["location_base"].(string); ok {
					gotBase := loc.Scheme + "://" + loc.Host + loc.Path
					if gotBase != wantBase {
						t.Errorf("location base = %q, want %q", gotBase, wantBase)
					}
				}
				if wantCodeFields, ok := want["decrypted_code_fields"].(map[string]any); ok {
					plain, err := cipher.Decrypt(loc.Query().Get("code"))
					if err != nil {
						t.Fatalf("decrypt auth code: %v", err)
					}
					var decoded map[string]any
					_ = json.Unmarshal(plain, &decoded)
					for _, k := range []string{"client_id", "redirect_uri", "user_id", "code_challenge", "code_challenge_method"} {
						if !reflect.DeepEqual(decoded[k], wantCodeFields[k]) {
							t.Errorf("code field %s = %#v, want %#v", k, decoded[k], wantCodeFields[k])
						}
					}
					if !reflect.DeepEqual(decoded["scopes"], wantCodeFields["scopes"]) {
						t.Errorf("code scopes = %#v, want %#v", decoded["scopes"], wantCodeFields["scopes"])
					}
				}
				if wantFragKeys, ok := want["fragment_keys"].([]any); ok {
					fragVals, _ := url.ParseQuery(loc.Fragment)
					for _, k := range wantFragKeys {
						if !fragVals.Has(k.(string)) {
							t.Errorf("missing fragment key %q in %q", k, loc.Fragment)
						}
					}
				}
				checkEvents(t, *events, want["events"])

			case "token":
				form := url.Values{}
				if bm, ok := in["body"].(map[string]any); ok {
					for k, v := range bm {
						form.Set(k, v.(string))
					}
				}
				if vk, ok := in["vector_key"].(string); ok && vk != "" {
					vec := keys.Vectors[vk]
					ct := vec.CiphertextKey
					if in["encryption_mode"] == "password" {
						ct = vec.CiphertextPassword
					}
					switch form.Get("grant_type") {
					case "authorization_code":
						form.Set("code", ct)
					case "refresh_token":
						form.Set("refresh_token", ct)
					}
				}
				req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if hm, ok := in["headers"].(map[string]any); ok {
					for k, v := range hm {
						req.Header.Set(k, v.(string))
					}
				}
				rec := httptest.NewRecorder()
				err := srv.RespondToAccessTokenRequest(req, rec)
				if err != nil {
					var se *oauth2.ServerError
					if !errors.As(err, &se) {
						t.Fatalf("unexpected non-ServerError: %v", err)
					}
					_ = se.WriteHTTPResponse(rec, false)
					if rec.Code != int(want["status"].(float64)) {
						t.Errorf("status = %d, want %d", rec.Code, int(want["status"].(float64)))
					}
					if se.ErrorType != want["error_type"].(string) {
						t.Errorf("error_type = %q, want %q", se.ErrorType, want["error_type"])
					}
					if wantHeaders, ok := want["headers"].(map[string]any); ok {
						for hk, hv := range wantHeaders {
							if got := rec.Header().Get(hk); got != hv.(string) {
								t.Errorf("header %q = %q, want %q", hk, got, hv)
							}
						}
					}
					if wantBody, ok := want["body_json"].(map[string]any); ok {
						var gotBody map[string]any
						_ = json.Unmarshal(rec.Body.Bytes(), &gotBody)
						if gotBody["error"] != wantBody["error"] || gotBody["error_description"] != wantBody["error_description"] {
							t.Errorf("body = %#v, want %#v", gotBody, wantBody)
						}
					}
					checkEvents(t, *events, want["events"])
					return
				}

				if rec.Code != int(want["status"].(float64)) {
					t.Fatalf("status = %d, want %d (body=%s)", rec.Code, int(want["status"].(float64)), rec.Body.String())
				}
				var gotJSON map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &gotJSON); err != nil {
					t.Fatalf("unmarshal token json: %v", err)
				}
				if gotJSON["token_type"] != want["token_type"] {
					t.Errorf("token_type = %v, want %v", gotJSON["token_type"], want["token_type"])
				}
				_, hasRT := gotJSON["refresh_token"]
				if hasRT != want["has_refresh_token"].(bool) {
					t.Errorf("has_refresh_token = %v, want %v", hasRT, want["has_refresh_token"])
				}
				claims, err := oauth2.VerifyAccessToken(gotJSON["access_token"].(string), pubKey, oauth2.WithVerifyClock(func() time.Time { return fixedNow }))
				if err != nil {
					t.Fatalf("verify issued access_token: %v", err)
				}
				wantSummary := want["jwt_claims_summary"].(map[string]any)
				if claims.ClientID != wantSummary["aud"].(string) || claims.Subject != wantSummary["sub"].(string) {
					t.Errorf("jwt aud/sub = (%q, %q), want (%q, %q)", claims.ClientID, claims.Subject, wantSummary["aud"], wantSummary["sub"])
				}
				wantScopes := toStringSlice(wantSummary["scopes"])
				if !reflect.DeepEqual(claims.Scopes, wantScopes) {
					t.Errorf("jwt scopes = %v, want %v", claims.Scopes, wantScopes)
				}
				if wantRT, ok := want["decrypted_refresh_fields"].(map[string]any); ok {
					plainRT, err := cipher.Decrypt(gotJSON["refresh_token"].(string))
					if err != nil {
						t.Fatalf("decrypt refresh_token: %v", err)
					}
					var rtObj map[string]any
					_ = json.Unmarshal(plainRT, &rtObj)
					if rtObj["client_id"] != wantRT["client_id"] || rtObj["user_id"] != wantRT["user_id"] {
						t.Errorf("refresh_token payload = %#v, want %#v", rtObj, wantRT)
					}
				}
				checkEvents(t, *events, want["events"])

			case "device_authorize":
				form := url.Values{}
				if bm, ok := in["body"].(map[string]any); ok {
					for k, v := range bm {
						form.Set(k, v.(string))
					}
				}
				req := httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				err := srv.RespondToDeviceAuthorizationRequest(req, rec)
				if err != nil {
					var se *oauth2.ServerError
					if !errors.As(err, &se) {
						t.Fatalf("unexpected error: %v", err)
					}
					_ = se.WriteHTTPResponse(rec, false)
					if rec.Code != int(want["status"].(float64)) || se.ErrorType != want["error_type"].(string) {
						t.Errorf("got (%d, %q), want (%d, %q)", rec.Code, se.ErrorType, int(want["status"].(float64)), want["error_type"])
					}
					return
				}
				var gotJSON map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &gotJSON)
				if rec.Code != int(want["status"].(float64)) {
					t.Fatalf("status = %d, want %d", rec.Code, int(want["status"].(float64)))
				}
				if gotJSON["verification_uri"] != want["verification_uri"] {
					t.Errorf("verification_uri = %v, want %v", gotJSON["verification_uri"], want["verification_uri"])
				}
				if len(gotJSON["user_code"].(string)) != int(want["user_code_length"].(float64)) {
					t.Errorf("user_code length mismatch")
				}
				if len(gotJSON["device_code"].(string)) != int(want["device_code_length"].(float64)) {
					t.Errorf("device_code length mismatch")
				}
				_, hasInt := gotJSON["interval"]
				if hasInt != want["has_interval"].(bool) {
					t.Errorf("has_interval = %v, want %v", hasInt, want["has_interval"])
				}
				_, hasComplete := gotJSON["verification_uri_complete"]
				if hasComplete != want["has_verification_uri_complete"].(bool) {
					t.Errorf("has_verification_uri_complete = %v, want %v", hasComplete, want["has_verification_uri_complete"])
				}

			case "device_token":
				bm := in["body"].(map[string]any)
				dc := &oauth2.DeviceCodeEntity{}
				dc.SetIdentifier(bm["device_code"].(string))
				dc.SetUserCode("BCDFGHJK")
				dc.SetVerificationURI("https://auth.example.test/device")
				dc.SetInterval(5)
				dc.AddScope(oauth2.ScopeEntity{ID: "read"})

				state := in["device_state"].(string)
				ownerID := "client-public"
				if state == "approved_other_client" {
					ownerID = "client-other"
				}
				ownerClient, _ := store.GetClient(context.Background(), ownerID)
				dc.SetClient(ownerClient)
				if state == "expired" {
					dc.SetExpiry(time.Unix(1577836800, 0).UTC())
				} else {
					dc.SetExpiry(time.Unix(4070908800, 0).UTC())
				}
				switch state {
				case "polled_just_now":
					dc.SetLastPolledAt(fixedNow)
				case "revoked":
					_ = store.RevokeDeviceCode(context.Background(), dc.Identifier())
				case "denied":
					dc.SetUserIdentifier("user-42")
					dc.SetUserApproved(false)
				case "approved", "approved_other_client":
					dc.SetUserIdentifier("user-42")
					dc.SetUserApproved(true)
				}
				_ = store.PersistDeviceCode(context.Background(), dc)

				form := url.Values{}
				for k, v := range bm {
					form.Set(k, v.(string))
				}
				req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				err := srv.RespondToAccessTokenRequest(req, rec)
				if err != nil {
					var se *oauth2.ServerError
					if !errors.As(err, &se) {
						t.Fatalf("unexpected error: %v", err)
					}
					_ = se.WriteHTTPResponse(rec, false)
					if rec.Code != int(want["status"].(float64)) || se.ErrorType != want["error_type"].(string) {
						t.Errorf("got (%d, %q), want (%d, %q)", rec.Code, se.ErrorType, int(want["status"].(float64)), want["error_type"])
					}
					checkEvents(t, *events, want["events"])
					return
				}
				var gotJSON map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &gotJSON)
				if rec.Code != int(want["status"].(float64)) || gotJSON["token_type"] != want["token_type"] {
					t.Fatalf("unexpected device token response: status=%d body=%s", rec.Code, rec.Body.String())
				}
				revoked, _ := store.IsDeviceCodeRevoked(context.Background(), dc.Identifier())
				if revoked != want["device_code_revoked"].(bool) {
					t.Errorf("device_code_revoked = %v, want %v", revoked, want["device_code_revoked"])
				}
				checkEvents(t, *events, want["events"])

			default:
				t.Fatalf("unknown grant case kind %q", kind)
			}
		})
	}
}

func TestConformanceResourceServer(t *testing.T) {
	t.Parallel()
	keys := loadConformanceKeys(t)
	privKey, _ := oauth2.NewCryptKey(keys.RSA2048PrivatePEM)
	pubKey, _ := oauth2.NewCryptKey(keys.RSA2048PublicPEM)
	defuseKey, _ := oauth2.ParseDefuseKey(keys.DefuseKeyASCII)

	type resCaseInput struct {
		ID           string `json:"id"`
		JWTKind      string `json:"jwt_kind"`
		HeaderPrefix string `json:"header_prefix"`
		Revoked      bool   `json:"revoked"`
	}
	type resCasesFile struct {
		ResourceCases []resCaseInput `json:"resource_cases"`
	}
	type resFixFile struct {
		Cases []map[string]any `json:"cases"`
	}
	inputs := readJSONFixture[resCasesFile](t, "cases/resource-server.json")
	fix := readJSONFixture[resFixFile](t, "fixtures/resource-server.json")
	if len(fix.Cases) != 14 {
		t.Fatalf("expected 14 resource-server cases, got %d", len(fix.Cases))
	}
	inByID := make(map[string]resCaseInput, len(inputs.ResourceCases))
	for _, in := range inputs.ResourceCases {
		inByID[in.ID] = in
	}

	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	for _, want := range fix.Cases {
		id := want["id"].(string)
		t.Run(id, func(t *testing.T) {
			if id == "middleware-authorization-server" {
				store := newConformanceStore()
				srv, _ := oauth2.NewAuthorizationServer(store, store, store, privKey, defuseKey, oauth2.WithClock(func() time.Time { return fixedNow }))
				_ = srv.EnableGrantType(oauth2.NewClientCredentialsGrant(), time.Hour)

				okNext := false
				okHandler := oauth2.AuthorizationServerMiddleware(srv)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
					okNext = true
				}))
				okRec := httptest.NewRecorder()
				okHandler.ServeHTTP(okRec, postForm("/oauth/token", url.Values{
					"grant_type":    {"client_credentials"},
					"client_id":     {"client-confidential"},
					"client_secret": {"secret-confidential"},
					"scope":         {"read"},
				}, "", ""))
				if okRec.Code != int(want["ok_status"].(float64)) || okNext != want["ok_next_called"].(bool) {
					t.Errorf("ok middleware = (%d, %v), want (%d, %v)", okRec.Code, okNext, int(want["ok_status"].(float64)), want["ok_next_called"])
				}

				errNext := false
				errHandler := oauth2.AuthorizationServerMiddleware(srv)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
					errNext = true
				}))
				errRec := httptest.NewRecorder()
				errHandler.ServeHTTP(errRec, postForm("/oauth/token", url.Values{"grant_type": {"unknown"}}, "", ""))
				if errRec.Code != int(want["err_status"].(float64)) || errNext != want["err_next_called"].(bool) {
					t.Errorf("err middleware = (%d, %v), want (%d, %v)", errRec.Code, errNext, int(want["err_status"].(float64)), want["err_next_called"])
				}
				return
			}

			in := inByID[id]
			store := newConformanceStore()
			if in.Revoked {
				_ = store.RevokeAccessToken(context.Background(), "jti-user-001")
			}
			rs, err := oauth2.NewResourceServer(store, pubKey, oauth2.WithResourceClock(func() time.Time { return fixedNow }))
			if err != nil {
				t.Fatalf("NewResourceServer: %v", err)
			}

			req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
			switch in.JWTKind {
			case "none_header":
			case "empty_bearer":
				req.Header.Set("Authorization", "Bearer ")
			default:
				prefix := in.HeaderPrefix
				if prefix == "" {
					prefix = "Bearer "
				}
				req.Header.Set("Authorization", prefix+want["jwt"].(string))
			}

			mwNext := false
			var mwTok *oauth2.AuthenticatedToken
			mwRec := httptest.NewRecorder()
			oauth2.ResourceServerMiddleware(rs)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mwNext = true
				mwTok, _ = oauth2.TokenFromContext(r.Context())
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(mwRec, req)

			if mwNext != want["middleware_next_called"].(bool) || mwRec.Code != int(want["middleware_status"].(float64)) {
				t.Errorf("middleware = (next=%v, status=%d), want (next=%v, status=%d)",
					mwNext, mwRec.Code, want["middleware_next_called"], int(want["middleware_status"].(float64)))
			}

			_, tok, err := rs.ValidateAuthenticatedRequest(req)
			wantValid := want["valid"].(bool)
			if wantValid {
				if err != nil {
					t.Fatalf("expected valid token, got err: %v", err)
				}
				attrs := want["attributes"].(map[string]any)
				if tok.AccessTokenID != attrs["oauth_access_token_id"].(string) ||
					tok.ClientID != attrs["oauth_client_id"].(string) ||
					tok.UserID != attrs["oauth_user_id"].(string) ||
					!reflect.DeepEqual(tok.Scopes, toStringSlice(attrs["oauth_scopes"])) {
					t.Errorf("token attrs = %+v, want %+v", tok, attrs)
				}
				if mwTok == nil || mwTok.AccessTokenID != tok.AccessTokenID {
					t.Errorf("middleware token mismatch: %+v", mwTok)
				}
			} else {
				if err == nil {
					t.Fatal("expected error for invalid resource request, got nil")
				}
				var se *oauth2.ServerError
				if !errors.As(err, &se) {
					t.Fatalf("expected *ServerError, got %v", err)
				}
				if se.ErrorType != want["error_type"].(string) || se.HTTPStatusCode != int(want["status"].(float64)) {
					t.Errorf("error = (%q, %d), want (%q, %d)", se.ErrorType, se.HTTPStatusCode, want["error_type"], int(want["status"].(float64)))
				}
			}
		})
	}
}

func toStringSlice(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		out = append(out, item.(string))
	}
	return out
}

func checkEvents(t *testing.T, got []string, wantRaw any) {
	t.Helper()
	want := toStringSlice(wantRaw)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !slices.Equal(got, want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}
