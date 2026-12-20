package config

import (
	"strings"
	"testing"
)

// The three keys of core v0.25.0: off by default, each with its variable.
func TestSessionEventKnobs(t *testing.T) {
	cfg, err := loadDoc(t, baseDoc(), baseEnv())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Sessions.EmitRevokedEvents || cfg.Sessions.RevokeOthersOnPasswordChange || cfg.Registration.CheckEmail {
		t.Fatalf("a v0.25.0 knob is on by default: %+v %+v", cfg.Sessions, cfg.Registration)
	}
	vars := map[string]string{
		"sessions.emitRevokedEvents":            "AWESOME_AUTH_SESSIONS_EMIT_REVOKED_EVENTS",
		"sessions.revokeOthersOnPasswordChange": "AWESOME_AUTH_SESSIONS_REVOKE_OTHERS_ON_PASSWORD_CHANGE",
		"registration.checkEmail":               "AWESOME_AUTH_REGISTRATION_CHECK_EMAIL",
	}
	env := baseEnv()
	for path, name := range vars {
		env[name] = "true"
		if w := warningsAt(cfg, path); len(w) != 0 {
			t.Errorf("the default document warns about %s: %v", path, w)
		}
	}
	load := func(capable bool) (*Config, error) {
		return Load(t.Context(), Options{
			Document: baseDoc(), Getenv: getenvFrom(env),
			Capabilities: func(string) StoreCapabilities {
				return StoreCapabilities{ListUsers: true, MigrationMarker: true, RevokeUserSessions: capable}
			},
		})
	}
	cfg, err = load(true)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Sessions.EmitRevokedEvents || !cfg.Sessions.RevokeOthersOnPasswordChange || !cfg.Registration.CheckEmail {
		t.Errorf("a knob did not load from its variable: %+v %+v", cfg.Sessions, cfg.Registration)
	}
	for path, name := range vars {
		if got := cfg.Source(path); got != name {
			t.Errorf("source of %s = %q, want %q", path, got, name)
		}
	}
	// Without the tools surface nobody hears the event, and the loader says so.
	ws := warningsAt(cfg, "sessions.emitRevokedEvents")
	if len(ws) != 1 || !strings.Contains(ws[0].Problem, "tools.enabled") {
		t.Errorf("warnings = %v, want one that names tools.enabled", ws)
	}
	// A driver that cannot end an account's sessions refuses the change's.
	_, err = load(false)
	if d := requireRule(t, err, RuleStoreRequired, "sessions.revokeOthersOnPasswordChange"); !strings.Contains(d.Problem, "OtherSessionsRevoker") {
		t.Errorf("the refusal does not name what the driver lacks: %s", d.Problem)
	}
}
