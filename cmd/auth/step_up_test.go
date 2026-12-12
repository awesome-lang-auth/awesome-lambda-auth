package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
	awsintegration "github.com/nik2208/awesome-lambda-auth/internal/integration/aws"
	ddbstore "github.com/nik2208/awesome-lambda-auth/internal/store/dynamodb"
)

// Session step-up (awesome-go-auth v0.20.0): GET <prefix>/2fa/step-up/methods
// and POST <prefix>/2fa/step-up, through the deployed Lambda path. The core
// answers both 501 on a session store without auth.SessionAuthenticationStore,
// so the DynamoDB variant is what proves a deployed realm serves them: the
// store records the factor, and a refresh — which reads the row back — carries
// the new mfa_at.

// totpStepUpSession registers an account, enrols TOTP and completes the
// password-and-TOTP login: a bearer session bound to the authenticator.
func totpStepUpSession(t *testing.T, app *App, email string) (secret, access, refresh string) {
	t.Helper()
	bearer := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
	login := registerAndLogin(t, app, bearer, email)
	first, _ := decodeBody(t, login)["accessToken"].(string)
	withToken := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+first)
	setup := invoke(t, app, http.MethodPost, "/auth/2fa/setup", withToken, nil, `{}`)
	if setup.StatusCode != http.StatusOK {
		t.Fatalf("2fa/setup status = %d (body %s)", setup.StatusCode, setup.Body)
	}
	secret, _ = decodeBody(t, setup)["secret"].(string)
	enable := invoke(t, app, http.MethodPost, "/auth/2fa/verify-setup", withToken, nil,
		`{"secret":"`+secret+`","token":"`+totpCodeNow(t, secret)+`"}`)
	if enable.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify-setup status = %d (body %s)", enable.StatusCode, enable.Body)
	}
	challenge := invoke(t, app, http.MethodPost, "/auth/login", bearer, nil, loginBody(email, testPassword))
	tempToken, _ := decodeBody(t, challenge)["tempToken"].(string)
	verify := invoke(t, app, http.MethodPost, "/auth/2fa/verify", bearer, nil,
		`{"tempToken":"`+tempToken+`","totpCode":"`+totpCodeNow(t, secret)+`"}`)
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify status = %d (body %s)", verify.StatusCode, verify.Body)
	}
	pair := decodeBody(t, verify)
	access, _ = pair["accessToken"].(string)
	refresh, _ = pair["refreshToken"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("2fa/verify returned no pair: %s", verify.Body)
	}
	return secret, access, refresh
}

func claimInt(t *testing.T, token, name string) int64 {
	t.Helper()
	v, ok := amrClaims(t, token)[name].(float64)
	if !ok {
		t.Fatalf("token carries no %s claim: %v", name, amrClaims(t, token))
	}
	return int64(v)
}

// driveStepUp: the methods list offers TOTP; a TOTP step-up answers a fresh
// access token alone, same session, mfa_at moved; the next refresh carries
// it; and the wrong code that reaches the budget revokes the session, whose
// refresh then dies.
func driveStepUp(t *testing.T, app *App, email string) {
	t.Helper()
	bearer := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)
	secret, access, refresh := totpStepUpSession(t, app, email)
	withToken := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+access)
	loginMFA := claimInt(t, access, auth.ClaimMFAAt)

	methods := invoke(t, app, http.MethodGet, "/auth/2fa/step-up/methods", withToken, nil, "")
	if methods.StatusCode != http.StatusOK {
		t.Fatalf("GET /auth/2fa/step-up/methods = %d %s, want 200", methods.StatusCode, methods.Body)
	}
	listed, _ := decodeBody(t, methods)["available2faMethods"].([]any)
	if len(listed) != 1 || listed[0] != auth.TwoFactorMethodTOTP {
		t.Fatalf("step-up methods = %v, want [totp]", listed)
	}

	time.Sleep(1100 * time.Millisecond) // a moved mfa_at must show in seconds
	step := invoke(t, app, http.MethodPost, "/auth/2fa/step-up", withToken, nil,
		`{"method":"totp","code":"`+totpCodeNow(t, secret)+`"}`)
	if step.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/2fa/step-up = %d %s, want 200", step.StatusCode, step.Body)
	}
	body := decodeBody(t, step)
	stepped, _ := body["accessToken"].(string)
	if stepped == "" {
		t.Fatalf("the step-up answered no access token: %s", step.Body)
	}
	if _, minted := body["refreshToken"]; minted {
		t.Fatalf("the step-up minted a refresh token: %s", step.Body)
	}
	if amrClaims(t, stepped)["sid"] != amrClaims(t, access)["sid"] {
		t.Fatal("the step-up opened a new session")
	}
	stepMFA := claimInt(t, stepped, auth.ClaimMFAAt)
	if stepMFA <= loginMFA {
		t.Fatalf("mfa_at did not move: login %d, step-up %d", loginMFA, stepMFA)
	}
	wantAMR(t, "after the step-up", stepped, auth.AMRPassword, auth.AMROTP)

	rotated := invoke(t, app, http.MethodPost, "/auth/refresh", bearer, nil, `{"refreshToken":"`+refresh+`"}`)
	if rotated.StatusCode != http.StatusOK {
		t.Fatalf("refresh after the step-up = %d %s", rotated.StatusCode, rotated.Body)
	}
	next, _ := decodeBody(t, rotated)["accessToken"].(string)
	if got := claimInt(t, next, auth.ClaimMFAAt); got != stepMFA {
		t.Fatalf("the refresh carries mfa_at %d, want the step-up's %d", got, stepMFA)
	}
	nextRefresh, _ := decodeBody(t, rotated)["refreshToken"].(string)

	// The budget: four wrong codes are 401s, the fifth ends the session.
	withNext := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+next)
	wrong := `{"method":"totp","code":"` + wrongTOTPCode(t, secret) + `"}`
	for i := 1; i < auth.StepUpFailureLimit; i++ {
		if resp := invoke(t, app, http.MethodPost, "/auth/2fa/step-up", withNext, nil, wrong); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong code %d = %d %s, want 401", i, resp.StatusCode, resp.Body)
		}
	}
	last := invoke(t, app, http.MethodPost, "/auth/2fa/step-up", withNext, nil, wrong)
	if last.StatusCode != http.StatusUnauthorized || decodeBody(t, last)["code"] != "SESSION_REVOKED" {
		t.Fatalf("wrong code %d = %d %s, want 401 SESSION_REVOKED", auth.StepUpFailureLimit, last.StatusCode, last.Body)
	}
	if dead := invoke(t, app, http.MethodPost, "/auth/refresh", bearer, nil, `{"refreshToken":"`+nextRefresh+`"}`); dead.StatusCode == http.StatusOK {
		t.Fatalf("the session the budget revoked still refreshes: %s", dead.Body)
	}
}

// totpCodeAt is totpCodeNow's RFC 6238 for the step at, with no wait.
func totpCodeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	s := strings.ToUpper(strings.TrimSpace(secret))
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("TOTP secret %q is not base32: %v", secret, err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix())/30)
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// wrongTOTPCode is a code none of the steps around now produces.
func wrongTOTPCode(t *testing.T, secret string) string {
	t.Helper()
	valid := map[string]bool{}
	for d := -2; d <= 2; d++ {
		valid[totpCodeAt(t, secret, time.Now().Add(time.Duration(d)*30*time.Second))] = true
	}
	for _, c := range []string{"000000", "111111", "222222", "333333", "444444"} {
		if !valid[c] {
			return c
		}
	}
	t.Fatal("no wrong code found")
	return ""
}

func TestSessionStepUp(t *testing.T) {
	t.Parallel()
	driveStepUp(t, newTestApp(t, baseEnv()), "step-up-memory@example.test")
}

func TestDynamoDBSessionStepUp(t *testing.T) {
	endpoint, ok := localDynamoDBEndpoint()
	if !ok {
		t.Skip("DYNAMODB_ENDPOINT is not set; start DynamoDB Local and set it to run this end-to-end test")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_REGION", "us-east-1")

	ctx := context.Background()
	table := "authtest_cmd_stepup_" + randomSuffix(t)
	client, err := awsintegration.NewDynamoDBClient(ctx, awsintegration.DynamoDBOptions{Region: "us-east-1", Endpoint: endpoint})
	if err != nil {
		t.Skipf("cannot build a DynamoDB client for %s: %v", endpoint, err)
	}
	if err := ddbstore.CreateTable(ctx, client, table); err != nil {
		t.Skipf("cannot create %s at %s: %v", table, endpoint, err)
	}
	app, err := New(ctx, Options{
		Getenv: envFunc(with(baseEnv(),
			"AWESOME_AUTH_STORES_DRIVER", config.StoreDriverDynamoDB,
			"AWESOME_AUTH_STORES_CONNECTION_TABLE_NAME", table,
			"AWESOME_AUTH_STORES_CONNECTION_REGION", "us-east-1",
			"AWESOME_AUTH_STORES_CONNECTION_ENDPOINT", endpoint,
		)),
		Logger:         discardLogger(),
		RateLimitClock: frozenRateLimitClock,
	})
	if err != nil {
		t.Fatalf("New with the dynamodb driver: %v", err)
	}
	driveStepUp(t, app, "step-up-dynamodb@example.test")
}

// TestStepUpRoutesAreServed: both routes reach the adapter on a default
// deployment. Without a token each answers the access gate's refusal, never a
// 404 and never the 501 of a store without the seam.
func TestStepUpRoutesAreServed(t *testing.T) {
	t.Parallel()
	app := newTestApp(t, baseEnv())
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/auth" + auth.StepUpMethodsRoute},
		{http.MethodPost, "/auth" + auth.StepUpRoute},
	} {
		resp := invoke(t, app, route.method, route.path, jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer), nil, "{}")
		if slices.Contains([]int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented}, resp.StatusCode) {
			t.Errorf("%s %s = %d %s; the adapter mounts it and the store backs it", route.method, route.path, resp.StatusCode, resp.Body)
		}
	}
}

// TestStepUpIsLimitedByClientAddressWhenNamed: rateLimit.scope 2fa-step-up
// puts POST <prefix>/2fa/step-up — whose {"method":"sms"} texts a code — under
// the limiter, keyed by client address; GET …/methods is not counted. The
// default scope leaves it out.
func TestStepUpIsLimitedByClientAddressWhenNamed(t *testing.T) {
	t.Parallel()
	const budget = 3
	named := newTestApp(t, with(baseEnv(),
		"AWESOME_AUTH_RATE_LIMIT_ENABLED", "true",
		"AWESOME_AUTH_RATE_LIMIT_SCOPE", "2fa-step-up",
		"AWESOME_AUTH_RATE_LIMIT_MAX", strconv.Itoa(budget),
	))
	const body = `{"method":"sms"}`
	for i := 1; i <= budget; i++ {
		if resp := invokeFrom(t, named, "203.0.113.70", http.MethodPost, "/auth"+auth.StepUpRoute, body); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("step-up %d of a budget of %d answered 429", i, budget)
		}
	}
	if resp := invokeFrom(t, named, "203.0.113.70", http.MethodPost, "/auth"+auth.StepUpRoute, body); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("step-up %d of a budget of %d answered %d %s, want 429", budget+1, budget, resp.StatusCode, resp.Body)
	}
	if resp := invokeFrom(t, named, "198.51.100.70", http.MethodPost, "/auth"+auth.StepUpRoute, body); resp.StatusCode == http.StatusTooManyRequests {
		t.Fatal("another address shares the step-up budget")
	}
	for i := 0; i <= budget; i++ {
		if resp := invokeFrom(t, named, "203.0.113.70", http.MethodGet, "/auth"+auth.StepUpMethodsRoute, ""); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatal("GET /2fa/step-up/methods is counted")
		}
	}

	unnamed := newTestApp(t, with(baseEnv(), "AWESOME_AUTH_RATE_LIMIT_MAX", strconv.Itoa(budget)))
	for i := 0; i <= budget+1; i++ {
		if resp := invokeFrom(t, unnamed, "203.0.113.71", http.MethodPost, "/auth"+auth.StepUpRoute, body); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatal("the default scope limits POST /2fa/step-up")
		}
	}
}
