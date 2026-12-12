package config

import (
	"strings"
	"testing"
)

// twoFactor.changeMaxAgeMinutes (awesome-go-auth v0.21.0): how recent a
// session's second factor must be to change the account's. cmd/auth's
// second_factor_change_test.go pins what reaches the core and what it then
// does on the wire; these pin the loader.

func TestSecondFactorChangeWindowIsTheCoresByDefault(t *testing.T) {
	cfg, err := loadDoc(t, baseDoc(), baseEnv())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TwoFactor.ChangeMaxAgeMinutes != 0 {
		t.Errorf("twoFactor.changeMaxAgeMinutes = %d by default, want 0 (the core's %d minutes)",
			cfg.TwoFactor.ChangeMaxAgeMinutes, DefaultSecondFactorChangeMaxAgeMinutes)
	}
	if w := warningsAt(cfg, "twoFactor.changeMaxAgeMinutes"); len(w) != 0 {
		t.Errorf("the default document warns about twoFactor.changeMaxAgeMinutes: %v", w)
	}
}

func TestSecondFactorChangeWindowLoadsFromTheEnvironment(t *testing.T) {
	env := baseEnv()
	env["AWESOME_AUTH_2FA_CHANGE_MAX_AGE_MINUTES"] = "30"
	cfg, err := loadDoc(t, baseDoc(), env)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TwoFactor.ChangeMaxAgeMinutes != 30 {
		t.Errorf("twoFactor.changeMaxAgeMinutes = %d, want 30", cfg.TwoFactor.ChangeMaxAgeMinutes)
	}
	if got, want := cfg.Source("twoFactor.changeMaxAgeMinutes"), "AWESOME_AUTH_2FA_CHANGE_MAX_AGE_MINUTES"; got != want {
		t.Errorf("source of twoFactor.changeMaxAgeMinutes = %q, want %q", got, want)
	}
}

// TestSecondFactorChangeWindowRange: 0 and 1..60 load, with or without any
// other twoFactor key; anything else is refused naming the key and the range,
// which the core would otherwise refuse at New with no key named.
func TestSecondFactorChangeWindowRange(t *testing.T) {
	const path = "twoFactor.changeMaxAgeMinutes"
	load := func(t *testing.T, minutes int) (*Config, error) {
		t.Helper()
		doc := baseDoc()
		set(doc, path, minutes)
		return loadDoc(t, doc, baseEnv())
	}
	for _, minutes := range []int{0, MinSecondFactorChangeMaxAgeMinutes, DefaultSecondFactorChangeMaxAgeMinutes, 30, MaxSecondFactorChangeMaxAgeMinutes} {
		cfg, err := load(t, minutes)
		if err != nil {
			t.Errorf("%d minutes refused: %v", minutes, err)
			continue
		}
		if cfg.TwoFactor.ChangeMaxAgeMinutes != minutes {
			t.Errorf("%d minutes loaded as %d", minutes, cfg.TwoFactor.ChangeMaxAgeMinutes)
		}
	}
	for _, minutes := range []int{-1, MaxSecondFactorChangeMaxAgeMinutes + 1, 1440} {
		_, err := load(t, minutes)
		d := requireRule(t, err, "", path)
		if !strings.Contains(d.Problem, "outside the 1-60") {
			t.Errorf("%d minutes refused without saying the range: %s", minutes, d.Problem)
		}
		if !strings.Contains(d.Remedy, "0 to keep the default of 10 minutes") {
			t.Errorf("%d minutes: the remedy does not name what 0 keeps: %s", minutes, d.Remedy)
		}
	}
}
