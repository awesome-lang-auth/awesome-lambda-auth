package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
)

// email.verification.mode reaches the core (WithEmailVerificationMode), through
// the deployed Lambda path: strict refuses a fresh login until the link is
// used, lazy signs the account in and keeps the address unverified until the
// link is used, none — the default — is the behaviour every deployment had.
// Under lazy and strict the registration mails the first link
// (WithSendVerificationOnRegister), because /send-verification-email needs a
// session strict never gives an unverified account.

var verificationTokenPattern = regexp.MustCompile(`verify-email\?token=([A-Za-z0-9_\-]+)`)

// verificationTokens is every verify-email token the fake mailer holds for to,
// oldest first.
func verificationTokens(t *testing.T, d *deliveryApp, to string) []string {
	t.Helper()
	var out []string
	for _, msg := range d.mail.messages() {
		if msg.To != to {
			continue
		}
		for _, part := range []string{msg.Body, msg.Text} {
			if m := verificationTokenPattern.FindStringSubmatch(part); m != nil {
				out = append(out, m[1])
				break
			}
		}
	}
	return out
}

func verificationApp(t *testing.T, mode string) *deliveryApp {
	t.Helper()
	env := mailerEnv(baseEnv())
	if mode != "" {
		env = with(env, "AWESOME_AUTH_EMAIL_VERIFICATION_MODE", mode)
	}
	return newDeliveryApp(t, env)
}

func meOf(t *testing.T, app *App, access string) map[string]any {
	t.Helper()
	me := invoke(t, app, http.MethodGet, "/auth/me", jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+access), nil, "")
	if me.StatusCode != http.StatusOK {
		t.Fatalf("GET /me status = %d (body %s)", me.StatusCode, me.Body)
	}
	return decodeBody(t, me)
}

func TestEmailVerificationStrictRefusesAFreshLogin(t *testing.T) {
	t.Parallel()
	d := verificationApp(t, config.EmailVerificationStrict)
	bearer := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
	const email = "strict@example.test"

	reg := invoke(t, d.app, http.MethodPost, "/auth/register", bearer, nil, registerBody(email))
	if reg.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want 201 (body %s)", reg.StatusCode, reg.Body)
	}
	if _, ok := decodeBody(t, reg)["accessToken"]; ok {
		t.Fatalf("strict: the registration issued a session to an unverified account: %s", reg.Body)
	}
	for _, headers := range []map[string]string{bearer, jsonHeaders()} {
		login := invoke(t, d.app, http.MethodPost, "/auth/login", headers, nil, loginBody(email, testPassword))
		if login.StatusCode != http.StatusForbidden || decodeBody(t, login)["code"] != auth.CodeEmailNotVerified {
			t.Fatalf("strict: a fresh login answered %d %s, want 403 %s", login.StatusCode, login.Body, auth.CodeEmailNotVerified)
		}
		if len(login.Cookies) != 0 && strings.Contains(strings.Join(login.Cookies, ";"), "accessToken=") {
			t.Fatalf("strict: the refused login set a session cookie: %v", login.Cookies)
		}
	}

	tokens := verificationTokens(t, d, email)
	if len(tokens) != 1 {
		t.Fatalf("strict: %d verification mails to %s, want 1 (sent by the registration)", len(tokens), email)
	}
	verify := invoke(t, d.app, http.MethodGet, "/auth/verify-email?token="+url.QueryEscape(tokens[0]), jsonHeaders(), nil, "")
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("verify-email status = %d (body %s)", verify.StatusCode, verify.Body)
	}
	login := invoke(t, d.app, http.MethodPost, "/auth/login", bearer, nil, loginBody(email, testPassword))
	if login.StatusCode != http.StatusOK {
		t.Fatalf("strict: login after verification = %d (body %s), want 200", login.StatusCode, login.Body)
	}
	access, _ := decodeBody(t, login)["accessToken"].(string)
	if meOf(t, d.app, access)["isEmailVerified"] != true {
		t.Fatal("strict: /me says the verified address is not verified")
	}
}

func TestEmailVerificationLazySignsInUnverified(t *testing.T) {
	t.Parallel()
	d := verificationApp(t, config.EmailVerificationLazy)
	const email = "lazy@example.test"

	login := registerAndLogin(t, d.app, jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer), email)
	access, _ := decodeBody(t, login)["accessToken"].(string)
	if access == "" {
		t.Fatalf("lazy: the login returned no access token: %s", login.Body)
	}
	if meOf(t, d.app, access)["isEmailVerified"] != false {
		t.Fatal("lazy: a self-registered address counts as verified before the link is used")
	}
	if got := len(verificationTokens(t, d, email)); got != 1 {
		t.Fatalf("lazy: %d verification mails after registering, want 1", got)
	}

	// The authenticated resend works under lazy, and its link verifies.
	withToken := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+access)
	resend := invoke(t, d.app, http.MethodPost, "/auth/send-verification-email", withToken, nil, `{}`)
	if resend.StatusCode != http.StatusOK {
		t.Fatalf("lazy: send-verification-email = %d (body %s)", resend.StatusCode, resend.Body)
	}
	tokens := verificationTokens(t, d, email)
	if len(tokens) != 2 {
		t.Fatalf("lazy: %d verification mails after the resend, want 2", len(tokens))
	}
	verify := invoke(t, d.app, http.MethodGet, "/auth/verify-email?token="+url.QueryEscape(tokens[1]), jsonHeaders(), nil, "")
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("verify-email status = %d (body %s)", verify.StatusCode, verify.Body)
	}
	if meOf(t, d.app, access)["isEmailVerified"] != true {
		t.Fatal("lazy: the link did not mark the address verified")
	}
}

func TestEmailVerificationNoneKeepsTodaysBehaviour(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"", config.EmailVerificationNone} {
		d := verificationApp(t, mode)
		const email = "none@example.test"
		login := registerAndLogin(t, d.app, jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer), email)
		access, _ := decodeBody(t, login)["accessToken"].(string)
		if meOf(t, d.app, access)["isEmailVerified"] != true {
			t.Fatalf("mode %q: a self-registered address must count as verified, as before", mode)
		}
		if got := len(verificationTokens(t, d, email)); got != 0 {
			t.Fatalf("mode %q: %d verification mails, want none", mode, got)
		}
	}
}

// The mode is wired, so unwiredKnobs no longer reports it; a mode that needs a
// verification mail on a deployment that cannot send one is reported instead.
func TestEmailVerificationModeIsNoLongerAnUnwiredKnob(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		env         map[string]string
		wantNoMail  bool
		wantAnyGaps bool
	}{
		{"strict with a mailer", mailerEnv(with(baseEnv(), "AWESOME_AUTH_EMAIL_VERIFICATION_MODE", "strict")), false, false},
		{"lazy with a webhook", webhookEnv(with(baseEnv(), "AWESOME_AUTH_EMAIL_VERIFICATION_MODE", "lazy"), testWebhookURL), false, false},
		{"strict with no delivery", with(baseEnv(), "AWESOME_AUTH_EMAIL_VERIFICATION_MODE", "strict"), true, true},
	} {
		cfg, err := config.Load(context.Background(), config.Options{Getenv: envFunc(tc.env)})
		if err != nil {
			t.Fatalf("%s: config.Load: %v", tc.name, err)
		}
		var modeGap, noMailGap bool
		for _, g := range unwiredKnobs(cfg) {
			if g.Path != "email.verification.mode" {
				continue
			}
			if strings.Contains(g.Problem, "no functional option") {
				modeGap = true
			}
			if strings.Contains(g.Problem, "no verification mail") {
				noMailGap = true
			}
		}
		if modeGap {
			t.Errorf("%s: unwiredKnobs still reports email.verification.mode as having no core option", tc.name)
		}
		if noMailGap != tc.wantNoMail {
			t.Errorf("%s: no-delivery gap reported = %v, want %v", tc.name, noMailGap, tc.wantNoMail)
		}
	}
}

// The consumer realm delivers through email.deliveryWebhook, not the mailer:
// under strict, the registration must POST exactly one email-verification
// delivery to the receiver, carrying the recipient, a token and the link base,
// and that token is what unlocks the login.
func TestEmailVerificationStrictRegistrationPostsTheWebhook(t *testing.T) {
	t.Parallel()
	rec := newWebhookReceiver(t)
	env := webhookEnv(with(baseEnv(), "AWESOME_AUTH_EMAIL_VERIFICATION_MODE", config.EmailVerificationStrict), rec.srv.URL+capabilityPath)
	d := newDeliveryAppWith(t, env, func(o *Options) { o.HTTPClient = rec.srv.Client() })
	bearer := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
	const email = "strict-hook@example.test"

	reg := invoke(t, d.app, http.MethodPost, "/auth/register", bearer, nil, registerBody(email))
	if reg.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want 201 (body %s)", reg.StatusCode, reg.Body)
	}
	posted := rec.deliveries()
	if len(posted) != 1 || posted[0].request.Kind != auth.DeliveryKindEmailVerification {
		kinds := make([]string, 0, len(posted))
		for _, p := range posted {
			kinds = append(kinds, p.request.Kind)
		}
		t.Fatalf("strict: the registration posted %v, want one %s delivery", kinds, auth.DeliveryKindEmailVerification)
	}
	var delivery auth.EmailVerificationDelivery
	if err := json.Unmarshal(posted[0].request.Delivery, &delivery); err != nil {
		t.Fatalf("decode delivery: %v", err)
	}
	if delivery.Email != email || delivery.Token == "" {
		t.Fatalf("strict: the delivery went to %q with token %q, want %q and a token", delivery.Email, delivery.Token, email)
	}
	if delivery.LinkBase == "" {
		t.Fatal("strict: the registration delivery has no link base, so the receiver cannot build the verify-email link")
	}

	if login := invoke(t, d.app, http.MethodPost, "/auth/login", bearer, nil, loginBody(email, testPassword)); login.StatusCode != http.StatusForbidden {
		t.Fatalf("strict: a fresh login answered %d %s, want 403", login.StatusCode, login.Body)
	}
	verify := invoke(t, d.app, http.MethodGet, "/auth/verify-email?token="+url.QueryEscape(delivery.Token), jsonHeaders(), nil, "")
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("verify-email status = %d (body %s)", verify.StatusCode, verify.Body)
	}
	if login := invoke(t, d.app, http.MethodPost, "/auth/login", bearer, nil, loginBody(email, testPassword)); login.StatusCode != http.StatusOK {
		t.Fatalf("strict: login after the webhook-delivered link = %d (body %s), want 200", login.StatusCode, login.Body)
	}
}
