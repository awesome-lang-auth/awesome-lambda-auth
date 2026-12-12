package main

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/events"
	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
	awsintegration "github.com/nik2208/awesome-lambda-auth/internal/integration/aws"
	ddbstore "github.com/nik2208/awesome-lambda-auth/internal/store/dynamodb"
)

// Changing a second factor asks for a recent one (awesome-go-auth v0.21.0,
// core deviation changing-a-second-factor-asks-for-a-recent-one), through the
// deployed Lambda path. On an account that has a factor, POST
// <prefix>/2fa/setup and /2fa/verify-setup with an access token, /2fa/disable
// and /add-phone answer 403 STEP_UP_REQUIRED to a session whose second factor
// is older than twoFactor.changeMaxAgeMinutes, and the client steps up and
// retries. The core reads the session's mfa_at from the session store, so the
// DynamoDB variant is what proves a deployed realm reads the row the step-up
// wrote; without a session lookup the gate answers 501.
//
// The core's clock is not injectable, so the tests age a session's second
// factor through the store seam the step-up itself writes with
// (auth.SessionAuthenticationStore.RecordSecondFactor), the same write a
// TOTP login or step-up made that long ago.

// capturingStores wraps a StoreFactory and keeps the session store it built.
type capturingStores struct {
	inner    StoreFactory
	sessions auth.SessionStore
}

func (c *capturingStores) factory(ctx context.Context, cfg *config.Config, log *slog.Logger) (auth.UserStore, auth.SessionStore, error) {
	users, sessions, err := c.inner(ctx, cfg, log)
	c.sessions = sessions
	return users, sessions, err
}

// ageSecondFactor moves the second factor of the session token belongs to back
// by age, keeping the methods its login presented.
func ageSecondFactor(t *testing.T, sessions auth.SessionStore, token string, age time.Duration) {
	t.Helper()
	recorder, ok := sessions.(auth.SessionAuthenticationStore)
	if !ok {
		t.Fatalf("the session store %T does not implement auth.SessionAuthenticationStore", sessions)
	}
	sid, _ := amrClaims(t, token)["sid"].(string)
	if sid == "" {
		t.Fatal("the access token carries no sid")
	}
	if _, err := recorder.RecordSecondFactor(context.Background(), sid, []string{auth.AMRPassword, auth.AMROTP}, time.Now().Add(-age)); err != nil {
		t.Fatalf("age the session's second factor: %v", err)
	}
}

func wantCode(t *testing.T, step string, resp events.APIGatewayV2HTTPResponse, status int, code string) {
	t.Helper()
	if resp.StatusCode != status || decodeBody(t, resp)["code"] != code {
		t.Fatalf("%s = %d %s, want %d %s", step, resp.StatusCode, resp.Body, status, code)
	}
}

// driveSecondFactorChange: a first enrolment on an access token alone is
// untouched; a session opened before the factor existed cannot step up and is
// told to sign in again; a session whose TOTP login is older than the window
// is answered STEP_UP_REQUIRED on all four routes and nothing is written; it
// steps up, retries with the access token the step-up answered, and replaces
// the authenticator, which the next login then asks for.
func driveSecondFactorChange(t *testing.T, app *App, sessions func() auth.SessionStore, email string) {
	t.Helper()
	bearerOnly := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
	bearerFor := func(token string) map[string]string {
		return jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+token)
	}

	// A first enrolment: the account has no factor, so a bare access token
	// still enrols one.
	login := registerAndLogin(t, app, bearerOnly, email)
	first, _ := decodeBody(t, login)["accessToken"].(string)
	setup := invoke(t, app, http.MethodPost, "/auth/2fa/setup", bearerFor(first), nil, `{}`)
	if setup.StatusCode != http.StatusOK {
		t.Fatalf("first 2fa/setup = %d %s, want 200", setup.StatusCode, setup.Body)
	}
	secret, _ := decodeBody(t, setup)["secret"].(string)
	if enable := invoke(t, app, http.MethodPost, "/auth/2fa/verify-setup", bearerFor(first), nil,
		`{"secret":"`+secret+`","token":"`+totpCodeNow(t, secret)+`"}`); enable.StatusCode != http.StatusOK {
		t.Fatalf("first 2fa/verify-setup = %d %s, want 200", enable.StatusCode, enable.Body)
	}

	// The session that enrolled it predates the factor: it is bound to none
	// and cannot step up, so it signs in again.
	wantCode(t, "2fa/setup on the session that predates the factor",
		invoke(t, app, http.MethodPost, "/auth/2fa/setup", bearerFor(first), nil, `{}`),
		http.StatusForbidden, auth.CodeReauthenticationRequired)

	// A password-and-TOTP login: inside the window, the change goes ahead.
	challenge := invoke(t, app, http.MethodPost, "/auth/login", bearerOnly, nil, loginBody(email, testPassword))
	temp, _ := decodeBody(t, challenge)["tempToken"].(string)
	verify := invoke(t, app, http.MethodPost, "/auth/2fa/verify", bearerOnly, nil,
		`{"tempToken":"`+temp+`","totpCode":"`+totpCodeNow(t, secret)+`"}`)
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify = %d %s", verify.StatusCode, verify.Body)
	}
	access, _ := decodeBody(t, verify)["accessToken"].(string)
	if fresh := invoke(t, app, http.MethodPost, "/auth/2fa/setup", bearerFor(access), nil, `{}`); fresh.StatusCode != http.StatusOK {
		t.Fatalf("2fa/setup right after a TOTP login = %d %s, want 200", fresh.StatusCode, fresh.Body)
	}

	// The same session, its TOTP eleven minutes old: past the default window.
	ageSecondFactor(t, sessions(), access, 11*time.Minute)
	for _, route := range []struct{ path, body string }{
		{"/auth/2fa/setup", `{}`},
		{"/auth/2fa/verify-setup", `{"secret":"` + secret + `","token":"` + totpCodeNow(t, secret) + `"}`},
		{"/auth/2fa/disable", `{}`},
		{"/auth/add-phone", `{"phoneNumber":"` + testPhone + `"}`},
	} {
		wantCode(t, "POST "+route.path+" with a stale second factor",
			invoke(t, app, http.MethodPost, route.path, bearerFor(access), nil, route.body),
			http.StatusForbidden, auth.CodeStepUpRequired)
	}
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearerFor(access), nil, ""))
	if me["isTotpEnabled"] != true {
		t.Fatalf("a refused /2fa/disable removed the factor: /me %v", me)
	}
	if phone, _ := me["phoneNumber"].(string); phone != "" {
		t.Fatalf("a refused /add-phone stored %q", phone)
	}

	// Step up, then retry with the access token the step-up answered.
	step := invoke(t, app, http.MethodPost, "/auth/2fa/step-up", bearerFor(access), nil,
		`{"method":"totp","code":"`+totpCodeNow(t, secret)+`"}`)
	if step.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/2fa/step-up = %d %s, want 200", step.StatusCode, step.Body)
	}
	stepped, _ := decodeBody(t, step)["accessToken"].(string)
	if stepped == "" {
		t.Fatalf("the step-up answered no access token: %s", step.Body)
	}
	retry := invoke(t, app, http.MethodPost, "/auth/2fa/setup", bearerFor(stepped), nil, `{}`)
	if retry.StatusCode != http.StatusOK {
		t.Fatalf("2fa/setup after the step-up = %d %s, want 200", retry.StatusCode, retry.Body)
	}
	replacement, _ := decodeBody(t, retry)["secret"].(string)
	if replacement == "" || replacement == secret {
		t.Fatalf("2fa/setup after the step-up answered secret %q (the enrolled one is %q)", replacement, secret)
	}
	if done := invoke(t, app, http.MethodPost, "/auth/2fa/verify-setup", bearerFor(stepped), nil,
		`{"secret":"`+replacement+`","token":"`+totpCodeNow(t, replacement)+`"}`); done.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify-setup after the step-up = %d %s, want 200", done.StatusCode, done.Body)
	}

	// The replacement is the factor the next login asks for.
	challenge = invoke(t, app, http.MethodPost, "/auth/login", bearerOnly, nil, loginBody(email, testPassword))
	temp, _ = decodeBody(t, challenge)["tempToken"].(string)
	if next := invoke(t, app, http.MethodPost, "/auth/2fa/verify", bearerOnly, nil,
		`{"tempToken":"`+temp+`","totpCode":"`+totpCodeNow(t, replacement)+`"}`); next.StatusCode != http.StatusOK {
		t.Fatalf("a login with the replacement authenticator = %d %s, want 200", next.StatusCode, next.Body)
	}
}

func TestChangingASecondFactorAsksForARecentOne(t *testing.T) {
	t.Parallel()
	stores := &capturingStores{inner: memoryStores}
	app, err := New(context.Background(), Options{
		Getenv:         envFunc(baseEnv()),
		Logger:         discardLogger(),
		Stores:         stores.factory,
		RateLimitClock: frozenRateLimitClock,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	driveSecondFactorChange(t, app, func() auth.SessionStore { return stores.sessions }, "factor-change-memory@example.test")
}

func TestDynamoDBChangingASecondFactorAsksForARecentOne(t *testing.T) {
	endpoint, ok := localDynamoDBEndpoint()
	if !ok {
		t.Skip("DYNAMODB_ENDPOINT is not set; start DynamoDB Local and set it to run this end-to-end test")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_REGION", "us-east-1")

	ctx := context.Background()
	table := "authtest_cmd_factorchange_" + randomSuffix(t)
	client, err := awsintegration.NewDynamoDBClient(ctx, awsintegration.DynamoDBOptions{Region: "us-east-1", Endpoint: endpoint})
	if err != nil {
		t.Skipf("cannot build a DynamoDB client for %s: %v", endpoint, err)
	}
	if err := ddbstore.CreateTable(ctx, client, table); err != nil {
		t.Skipf("cannot create %s at %s: %v", table, endpoint, err)
	}
	stores := &capturingStores{inner: defaultStoreFactory}
	app, err := New(ctx, Options{
		Getenv: envFunc(with(baseEnv(),
			"AWESOME_AUTH_STORES_DRIVER", config.StoreDriverDynamoDB,
			"AWESOME_AUTH_STORES_CONNECTION_TABLE_NAME", table,
			"AWESOME_AUTH_STORES_CONNECTION_REGION", "us-east-1",
			"AWESOME_AUTH_STORES_CONNECTION_ENDPOINT", endpoint,
		)),
		Logger:         discardLogger(),
		Stores:         stores.factory,
		RateLimitClock: frozenRateLimitClock,
	})
	if err != nil {
		t.Fatalf("New with the dynamodb driver: %v", err)
	}
	driveSecondFactorChange(t, app, func() auth.SessionStore { return stores.sessions }, "factor-change-dynamodb@example.test")
}

// TestSecondFactorChangeWindowReachesTheCore: twoFactor.changeMaxAgeMinutes
// is the core's window. At 15 minutes a TOTP login 11 minutes old still
// changes the factor, and one 16 minutes old is asked to step up.
func TestSecondFactorChangeWindowReachesTheCore(t *testing.T) {
	t.Parallel()
	stores := &capturingStores{inner: memoryStores}
	app, err := New(context.Background(), Options{
		Getenv:         envFunc(with(baseEnv(), "AWESOME_AUTH_2FA_CHANGE_MAX_AGE_MINUTES", "15")),
		Logger:         discardLogger(),
		Stores:         stores.factory,
		RateLimitClock: frozenRateLimitClock,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, access, _ := totpStepUpSession(t, app, "factor-change-window@example.test")
	withToken := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+access)

	ageSecondFactor(t, stores.sessions, access, 11*time.Minute)
	if resp := invoke(t, app, http.MethodPost, "/auth/2fa/setup", withToken, nil, `{}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("2fa/setup 11 minutes after the TOTP login, window 15 = %d %s, want 200", resp.StatusCode, resp.Body)
	}
	ageSecondFactor(t, stores.sessions, access, 16*time.Minute)
	wantCode(t, "2fa/setup 16 minutes after the TOTP login, window 15",
		invoke(t, app, http.MethodPost, "/auth/2fa/setup", withToken, nil, `{}`),
		http.StatusForbidden, auth.CodeStepUpRequired)
}
