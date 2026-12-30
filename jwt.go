package oauth2server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha256" // Registers SHA-256 for RSA/ECDSA signing.
	_ "crypto/sha512" // Registers SHA-384 and SHA-512 for RSA/ECDSA signing.
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"
)

// Algorithm identifies a pinned asymmetric JWS signing algorithm.
// Symmetric HMAC algorithms and "none" are intentionally unsupported to prevent
// algorithm confusion attacks.
type Algorithm string

const (
	// AlgRS256 is RSASSA-PKCS1-v1_5 using SHA-256 (league/oauth2-server default).
	AlgRS256 Algorithm = "RS256"
	// AlgRS384 is RSASSA-PKCS1-v1_5 using SHA-384.
	AlgRS384 Algorithm = "RS384"
	// AlgRS512 is RSASSA-PKCS1-v1_5 using SHA-512.
	AlgRS512 Algorithm = "RS512"
	// AlgES256 is ECDSA using P-256 and SHA-256.
	AlgES256 Algorithm = "ES256"
	// AlgES384 is ECDSA using P-384 and SHA-384.
	AlgES384 Algorithm = "ES384"
	// AlgES512 is ECDSA using P-521 and SHA-512.
	AlgES512 Algorithm = "ES512"
)

var strictBase64URL = base64.RawURLEncoding.Strict()

// Valid reports whether a is a supported asymmetric JWS algorithm.
func (a Algorithm) Valid() bool {
	switch a {
	case AlgRS256, AlgRS384, AlgRS512, AlgES256, AlgES384, AlgES512:
		return true
	default:
		return false
	}
}

func (a Algorithm) hashFunc() crypto.Hash {
	switch a {
	case AlgRS256, AlgES256:
		return crypto.SHA256
	case AlgRS384, AlgES384:
		return crypto.SHA384
	case AlgRS512, AlgES512:
		return crypto.SHA512
	default:
		return 0
	}
}

func (a Algorithm) ecCurveAndSize() (elliptic.Curve, int) {
	switch a {
	case AlgES256:
		return elliptic.P256(), 32
	case AlgES384:
		return elliptic.P384(), 48
	case AlgES512:
		return elliptic.P521(), 66
	default:
		return nil, 0
	}
}

// AccessTokenClaims holds the verified claims of an OAuth 2.0 JWT access token.
type AccessTokenClaims struct {
	TokenID   string
	ClientID  string
	Audiences []string
	Subject   string
	Scopes    []string
	IssuedAt  *time.Time
	NotBefore *time.Time
	ExpiresAt *time.Time
	KeyID     string
	Algorithm Algorithm
	Extra     map[string]any
}

// JWTOption configures JWT access token signing.
type JWTOption func(*jwtSignConfig)

type jwtSignConfig struct {
	algorithm Algorithm
	keyID     string
	clock     Clock
	extra     map[string]any
}

// WithJWTAlgorithm pins the asymmetric JWS algorithm for signing or verification.
func WithJWTAlgorithm(alg Algorithm) JWTOption {
	return func(c *jwtSignConfig) {
		c.algorithm = alg
	}
}

// WithJWTKeyID sets the protected "kid" header on signed JWTs.
func WithJWTKeyID(kid string) JWTOption {
	return func(c *jwtSignConfig) {
		c.keyID = kid
	}
}

// WithJWTClock overrides the clock used for iat/nbf when signing access tokens.
func WithJWTClock(clock Clock) JWTOption {
	return func(c *jwtSignConfig) {
		c.clock = clock
	}
}

// WithJWTExtraClaims merges additional custom claims into the JWT payload
// without overwriting standard OAuth claims (aud, jti, iat, nbf, exp, sub, scopes).
func WithJWTExtraClaims(claims map[string]any) JWTOption {
	return func(c *jwtSignConfig) {
		c.extra = claims
	}
}

// JWTVerifyOption configures JWT access token verification.
type JWTVerifyOption func(*jwtVerifyConfig)

type jwtVerifyConfig struct {
	algorithm         Algorithm
	clock             Clock
	leeway            time.Duration
	maxBytes          int
	requireExpiration bool
}

// WithVerifyAlgorithm pins the expected JWS algorithm when verifying JWTs.
func WithVerifyAlgorithm(alg Algorithm) JWTVerifyOption {
	return func(c *jwtVerifyConfig) {
		c.algorithm = alg
	}
}

// WithVerifyClock overrides the clock used to check temporal JWT claims.
func WithVerifyClock(clock Clock) JWTVerifyOption {
	return func(c *jwtVerifyConfig) {
		c.clock = clock
	}
}

// WithVerifyLeeway sets the acceptable clock skew leeway for exp, nbf, and iat.
func WithVerifyLeeway(leeway time.Duration) JWTVerifyOption {
	return func(c *jwtVerifyConfig) {
		if leeway >= 0 {
			c.leeway = leeway
		}
	}
}

// WithVerifyMaxBytes sets the maximum allowed compact JWT byte length.
func WithVerifyMaxBytes(limit int) JWTVerifyOption {
	return func(c *jwtVerifyConfig) {
		if limit > 0 {
			c.maxBytes = limit
		}
	}
}

// WithVerifyRequireExpiration requires tokens to include an "exp" claim.
func WithVerifyRequireExpiration(required bool) JWTVerifyOption {
	return func(c *jwtVerifyConfig) {
		c.requireExpiration = required
	}
}

// SignAccessToken signs an AccessToken into a compact JWS matching
// league/oauth2-server's AccessTokenTrait::convertToJWT.
func SignAccessToken(token AccessToken, privateKey *CryptKey, opts ...JWTOption) (string, error) {
	if token == nil {
		return "", errors.New("access token is nil")
	}
	if privateKey == nil || !privateKey.IsPrivate() {
		return "", fmt.Errorf("%w: private key is required to sign access token", ErrInvalidKey)
	}
	cfg := jwtSignConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	alg := cfg.algorithm
	if alg == "" {
		alg = privateKey.DefaultAlgorithm()
	}
	if !alg.Valid() {
		return "", fmt.Errorf("%w: unsupported JWT algorithm %q", ErrInvalidConfig, alg)
	}
	if err := checkKeyMatchesAlgorithm(privateKey.publicKey, alg); err != nil {
		return "", err
	}

	now := nowFrom(cfg.clock).UTC()
	nowSec := now.Unix()
	expSec := token.Expiry().UTC().Unix()

	clientID := ""
	if token.Client() != nil {
		clientID = token.Client().Identifier()
	}
	sub := token.UserIdentifier()
	if sub == "" {
		sub = clientID
	}

	scopeIDs := make([]string, 0, len(token.Scopes()))
	for _, s := range token.Scopes() {
		if s != nil {
			scopeIDs = append(scopeIDs, s.Identifier())
		}
	}

	claims := make(map[string]any, 7+len(cfg.extra))
	for k, v := range cfg.extra {
		claims[k] = v
	}
	claims["aud"] = clientID
	claims["jti"] = token.Identifier()
	claims["iat"] = nowSec
	claims["nbf"] = nowSec
	claims["exp"] = expSec
	claims["sub"] = sub
	claims["scopes"] = scopeIDs

	header := struct {
		Typ string    `json:"typ"`
		Alg Algorithm `json:"alg"`
		Kid string    `json:"kid,omitempty"`
	}{
		Typ: "JWT",
		Alg: alg,
		Kid: cfg.keyID,
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("encode jwt header: %w", err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode jwt claims: %w", err)
	}

	signingInput := strictBase64URL.EncodeToString(headerJSON) + "." + strictBase64URL.EncodeToString(payloadJSON)
	sig, err := signJWS([]byte(signingInput), privateKey.privateKey, alg)
	if err != nil {
		return "", err
	}
	return signingInput + "." + strictBase64URL.EncodeToString(sig), nil
}

// VerifyAccessToken parses, verifies, and validates an OAuth 2.0 JWT access token
// using a pinned asymmetric algorithm and public key.
func VerifyAccessToken(raw string, publicKey *CryptKey, opts ...JWTVerifyOption) (*AccessTokenClaims, error) {
	if publicKey == nil || !publicKey.IsPublic() {
		return nil, fmt.Errorf("%w: public key is required to verify access token", ErrInvalidKey)
	}
	cfg := jwtVerifyConfig{
		requireExpiration: true,
		maxBytes:          DefaultMaxTokenBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	expectedAlg := cfg.algorithm
	if expectedAlg == "" {
		expectedAlg = publicKey.DefaultAlgorithm()
	}
	if !expectedAlg.Valid() {
		return nil, fmt.Errorf("%w: unsupported JWT algorithm %q", ErrInvalidConfig, expectedAlg)
	}
	if err := checkKeyMatchesAlgorithm(publicKey.publicKey, expectedAlg); err != nil {
		return nil, err
	}

	if err := validateCompactJWTStructure(raw, cfg.maxBytes); err != nil {
		return nil, err
	}

	firstDot := strings.IndexByte(raw, '.')
	lastDot := strings.LastIndexByte(raw, '.')
	headerB64 := raw[:firstDot]
	payloadB64 := raw[firstDot+1 : lastDot]
	sigB64 := raw[lastDot+1:]

	headerBytes, err := strictBase64URL.DecodeString(headerB64)
	if err != nil || !utf8.Valid(headerBytes) {
		return nil, errors.New("invalid JWT header encoding")
	}
	payloadBytes, err := strictBase64URL.DecodeString(payloadB64)
	if err != nil || !utf8.Valid(payloadBytes) {
		return nil, errors.New("invalid JWT payload encoding")
	}
	sigBytes, err := strictBase64URL.DecodeString(sigB64)
	if err != nil {
		return nil, errors.New("invalid JWT signature encoding")
	}

	headerMap, err := decodeJSONObject(headerBytes)
	if err != nil {
		return nil, errors.New("invalid JWT header JSON")
	}
	if _, hasCrit := headerMap["crit"]; hasCrit {
		return nil, errors.New("unsupported critical JWT header")
	}
	algVal, ok := headerMap["alg"].(string)
	if !ok || algVal == "" || strings.EqualFold(algVal, "none") {
		return nil, errors.New("missing or disallowed JWT algorithm")
	}
	if Algorithm(algVal) != expectedAlg {
		return nil, errors.New("JWT algorithm mismatch")
	}

	if err := verifyJWS([]byte(raw[:lastDot]), sigBytes, publicKey.publicKey, expectedAlg); err != nil {
		return nil, errors.New("access token signature could not be verified")
	}

	claimsMap, err := decodeJSONObject(payloadBytes)
	if err != nil {
		return nil, errors.New("invalid JWT claims JSON")
	}

	now := nowFrom(cfg.clock).UTC()
	out, err := parseAndValidateClaims(claimsMap, now, cfg.leeway, cfg.requireExpiration)
	if err != nil {
		return nil, err
	}
	out.Algorithm = expectedAlg
	if kid, ok := headerMap["kid"].(string); ok {
		out.KeyID = kid
	}
	return out, nil
}

func validateCompactJWTStructure(raw string, maxBytes int) error {
	if raw == "" {
		return errors.New("empty JWT")
	}
	if maxBytes > 0 && len(raw) > maxBytes {
		return errors.New("JWT exceeds maximum allowed length")
	}
	dots := 0
	segLen := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_':
			segLen++
		case c == '.' && segLen > 0:
			dots++
			segLen = 0
		default:
			return errors.New("malformed JWT structure")
		}
	}
	if dots != 2 || segLen == 0 {
		return errors.New("malformed JWT structure")
	}
	return nil
}

func decodeJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := decodeUniqueJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("expected JSON object")
	}
	// Reject trailing tokens after the root object.
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return obj, nil
}

const maxJSONNestingDepth = 32

func decodeUniqueJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected JSON object key")
			}
			if _, exists := obj[key]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			v, err := decodeUniqueJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := decodeUniqueJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func parseAndValidateClaims(m map[string]any, now time.Time, leeway time.Duration, requireExp bool) (*AccessTokenClaims, error) {
	out := &AccessTokenClaims{
		Scopes: []string{},
		Extra:  make(map[string]any),
	}

	if jti, ok := m["jti"]; ok {
		s, ok := jti.(string)
		if !ok {
			return nil, errors.New("invalid jti claim")
		}
		out.TokenID = s
	}

	if aud, ok := m["aud"]; ok {
		switch v := aud.(type) {
		case string:
			if v != "" {
				out.Audiences = []string{v}
				out.ClientID = v
			}
		case []any:
			auds := make([]string, 0, len(v))
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("invalid aud claim entry")
				}
				auds = append(auds, s)
			}
			out.Audiences = auds
			if len(auds) > 0 {
				out.ClientID = auds[0]
			}
		default:
			return nil, errors.New("invalid aud claim")
		}
	}

	if sub, ok := m["sub"]; ok && sub != nil {
		s, ok := sub.(string)
		if !ok {
			return nil, errors.New("invalid sub claim")
		}
		out.Subject = s
	}

	if out.ClientID == "" || out.Subject == "" || out.TokenID == "" {
		return nil, errors.New("required token identity claim missing")
	}
	if scopesRaw, ok := m["scopes"]; ok && scopesRaw != nil {
		switch v := scopesRaw.(type) {
		case []any:
			scopes := make([]string, 0, len(v))
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("invalid scopes claim entry")
				}
				scopes = append(scopes, s)
			}
			out.Scopes = scopes
		case string:
			out.Scopes = splitScopes(v)
		default:
			return nil, errors.New("invalid scopes claim")
		}
	}

	// Temporal claims (LooseValidAt semantics matching lcobucci/jwt + optional requireExp).
	if rawExp, ok := m["exp"]; ok && rawExp != nil {
		t, err := parseNumericDate(rawExp)
		if err != nil {
			return nil, errors.New("invalid exp claim")
		}
		out.ExpiresAt = &t
		// Token is expired if now - leeway >= exp (lcobucci LooseValidAt: isExpired(now - leeway), i.e. now - leeway >= exp).
		if !now.Add(-leeway).Before(t) {
			return nil, errors.New("access token has expired")
		}
	} else if requireExp {
		return nil, errors.New("access token is missing exp claim")
	}

	if rawNbf, ok := m["nbf"]; ok && rawNbf != nil {
		t, err := parseNumericDate(rawNbf)
		if err != nil {
			return nil, errors.New("invalid nbf claim")
		}
		out.NotBefore = &t
		// Token is not yet valid if now + leeway < nbf.
		if now.Add(leeway).Before(t) {
			return nil, errors.New("access token is not yet valid")
		}
	}

	if rawIat, ok := m["iat"]; ok && rawIat != nil {
		t, err := parseNumericDate(rawIat)
		if err != nil {
			return nil, errors.New("invalid iat claim")
		}
		out.IssuedAt = &t
		// Token was issued in the future if now + leeway < iat.
		if now.Add(leeway).Before(t) {
			return nil, errors.New("access token issued in the future")
		}
	}

	for k, v := range m {
		switch k {
		case "jti", "aud", "sub", "scopes", "exp", "nbf", "iat":
			continue
		default:
			out.Extra[k] = v
		}
	}

	return out, nil
}

func parseNumericDate(raw any) (time.Time, error) {
	switch v := raw.(type) {
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return time.Unix(i, 0).UTC(), nil
		}
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return time.Time{}, errors.New("invalid numeric date")
		}
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC(), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return time.Time{}, errors.New("invalid numeric date")
		}
		sec, frac := math.Modf(v)
		return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC(), nil
	default:
		return time.Time{}, errors.New("numeric date must be a number")
	}
}

func checkKeyMatchesAlgorithm(pub crypto.PublicKey, alg Algorithm) error {
	switch alg {
	case AlgRS256, AlgRS384, AlgRS512:
		rk, ok := pub.(*rsa.PublicKey)
		if !ok || rk == nil || rk.N == nil || rk.N.BitLen() < MinRSABits {
			return fmt.Errorf("%w: algorithm %s requires an RSA key of at least %d bits", ErrInvalidKey, alg, MinRSABits)
		}
		return nil
	case AlgES256, AlgES384, AlgES512:
		ek, ok := pub.(*ecdsa.PublicKey)
		wantCurve, _ := alg.ecCurveAndSize()
		if !ok || ek == nil || ek.Curve != wantCurve {
			return fmt.Errorf("%w: algorithm %s requires matching EC curve", ErrInvalidKey, alg)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidConfig, alg)
	}
}

func signJWS(signingInput []byte, priv crypto.PrivateKey, alg Algorithm) ([]byte, error) {
	h := alg.hashFunc()
	hasher := h.New()
	hasher.Write(signingInput)
	digest := hasher.Sum(nil)

	switch alg {
	case AlgRS256, AlgRS384, AlgRS512:
		rk, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected RSA private key", ErrInvalidKey)
		}
		return rsa.SignPKCS1v15(rand.Reader, rk, h, digest)

	case AlgES256, AlgES384, AlgES512:
		ek, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: expected ECDSA private key", ErrInvalidKey)
		}
		r, s, err := ecdsa.Sign(rand.Reader, ek, digest)
		if err != nil {
			return nil, err
		}
		_, keyBytes := alg.ecCurveAndSize()
		sig := make([]byte, keyBytes*2)
		r.FillBytes(sig[:keyBytes])
		s.FillBytes(sig[keyBytes:])
		return sig, nil

	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidConfig, alg)
	}
}

func verifyJWS(signingInput, sig []byte, pub crypto.PublicKey, alg Algorithm) error {
	h := alg.hashFunc()
	hasher := h.New()
	hasher.Write(signingInput)
	digest := hasher.Sum(nil)

	switch alg {
	case AlgRS256, AlgRS384, AlgRS512:
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("expected RSA public key")
		}
		return rsa.VerifyPKCS1v15(rk, h, digest, sig)

	case AlgES256, AlgES384, AlgES512:
		ek, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("expected ECDSA public key")
		}
		_, keyBytes := alg.ecCurveAndSize()
		if len(sig) != keyBytes*2 {
			return errors.New("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:keyBytes])
		s := new(big.Int).SetBytes(sig[keyBytes:])
		if !ecdsa.Verify(ek, digest, r, s) {
			return errors.New("invalid ECDSA signature")
		}
		return nil

	default:
		return errors.New("unsupported algorithm")
	}
}
