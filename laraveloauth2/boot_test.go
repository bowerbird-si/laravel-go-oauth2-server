package laraveloauth2

import "testing"

func TestServicePrerequisites(t *testing.T) {
	cfg := DefaultConfig()
	if _, err := buildService(cfg); err == nil {
		t.Fatal("missing verification configuration")
	}
	cfg.EnableClientCredentials = true
	if _, err := buildService(cfg); err == nil {
		t.Fatal("missing signing configuration")
	}
}
