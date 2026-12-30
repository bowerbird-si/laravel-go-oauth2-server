package oauth2server

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBearerIdentity(t *testing.T) {
	for _, k := range []string{"aud", "sub", "jti"} {
		m := map[string]any{"aud": "app", "sub": "person", "jti": "id"}
		if _, err := parseAndValidateClaims(m, time.Now(), 0, false); err != nil {
			t.Fatal(err)
		}
		delete(m, k)
		if _, err := parseAndValidateClaims(m, time.Now(), 0, false); err == nil {
			t.Errorf("accepted missing %s", k)
		}
		m[k] = ""
		if _, err := parseAndValidateClaims(m, time.Now(), 0, false); err == nil {
			t.Errorf("accepted empty %s", k)
		}
	}
	for _, raw := range []string{"{}!", "{} {}"} {
		if _, err := decodeJSONObject([]byte(raw)); err == nil {
			t.Error("accepted trailing data")
		}
	}
}

type unavailableTracker struct{ *MemoryStore }

func (unavailableTracker) RecordTokens(context.Context, string, TokenPair) (bool, error) {
	return false, errors.New("unavailable")
}

func (unavailableTracker) CloseFamily(context.Context, string) ([]TokenPair, error) {
	return nil, errors.New("unavailable")
}

func TestFamilyStorageErrors(t *testing.T) {
	ctx := t.Context()
	store := NewMemoryStore()
	grant := baseGrant{refreshTokens: unavailableTracker{store}, deps: grantDeps{accessTokens: store}}
	access := &AccessTokenEntity{}
	access.SetIdentifier("a")
	refresh := &RefreshTokenEntity{}
	refresh.SetIdentifier("r")
	if err := grant.trackPair(ctx, "family", access, refresh); !errors.Is(err, ErrServerError) {
		t.Fatalf("record: %v", err)
	}
	a, _ := store.IsAccessTokenRevoked(ctx, "a")
	r, _ := store.IsRefreshTokenRevoked(ctx, "r")
	if !a || !r {
		t.Fatal("untracked pair remains active")
	}
	if err := grant.closeFamily(ctx, "family"); !errors.Is(err, ErrServerError) {
		t.Fatalf("close: %v", err)
	}
}
