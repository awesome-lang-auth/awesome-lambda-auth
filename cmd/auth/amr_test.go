package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
	awsintegration "github.com/nik2208/awesome-lambda-auth/internal/integration/aws"
	ddbstore "github.com/nik2208/awesome-lambda-auth/internal/store/dynamodb"
)

// U8 (TourismApp ADR-0004): the realm's access tokens say how the session was
// authenticated (amr) and when (auth_time), through the deployed Lambda path,
// and a refresh — which on the DynamoDB driver reads the session row back —
// keeps both. A store that dropped the methods would lose amr at the first
// refresh; the DynamoDB variant below is what proves the row keeps them.

func amrClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return claims
}

func wantAMR(t *testing.T, step, token string, want ...string) map[string]any {
	t.Helper()
	claims := amrClaims(t, token)
	raw, _ := claims[auth.ClaimAMR].([]any)
	got := make([]string, 0, len(raw))
	for _, v := range raw {
		s, _ := v.(string)
		got = append(got, s)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: amr = %v (claim %#v), want %v", step, got, claims[auth.ClaimAMR], want)
	}
	if at, ok := claims[auth.ClaimAuthTime].(float64); !ok || at <= 0 {
		t.Fatalf("%s: auth_time = %#v, want a NumericDate", step, claims[auth.ClaimAuthTime])
	}
	return claims
}

// driveAMR registers an account, checks a password-only login, enrols TOTP,
// signs in with password and code, and refreshes.
func driveAMR(t *testing.T, app *App, email string) {
	t.Helper()
	bearer := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer)

	login := registerAndLogin(t, app, bearer, email)
	access, _ := decodeBody(t, login)["accessToken"].(string)
	if access == "" {
		t.Fatalf("password login returned no access token: %s", login.Body)
	}
	wantAMR(t, "password-only login", access, auth.AMRPassword)

	withToken := jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer, "authorization", "Bearer "+access)
	setup := invoke(t, app, http.MethodPost, "/auth/2fa/setup", withToken, nil, `{}`)
	if setup.StatusCode != http.StatusOK {
		t.Fatalf("2fa/setup status = %d (body %s)", setup.StatusCode, setup.Body)
	}
	secret, _ := decodeBody(t, setup)["secret"].(string)
	enable := invoke(t, app, http.MethodPost, "/auth/2fa/verify-setup", withToken, nil,
		`{"secret":"`+secret+`","token":"`+totpCodeNow(t, secret)+`"}`)
	if enable.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify-setup status = %d (body %s)", enable.StatusCode, enable.Body)
	}

	challenge := invoke(t, app, http.MethodPost, "/auth/login", bearer, nil, loginBody(email, testPassword))
	body := decodeBody(t, challenge)
	if challenge.StatusCode != http.StatusOK || body["requiresTwoFactor"] != true {
		t.Fatalf("login of a TOTP account = %d %s, want the challenge", challenge.StatusCode, challenge.Body)
	}
	tempToken, _ := body["tempToken"].(string)
	verify := invoke(t, app, http.MethodPost, "/auth/2fa/verify", bearer, nil,
		`{"tempToken":"`+tempToken+`","totpCode":"`+totpCodeNow(t, secret)+`"}`)
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("2fa/verify status = %d (body %s)", verify.StatusCode, verify.Body)
	}
	pair := decodeBody(t, verify)
	mfaAccess, _ := pair["accessToken"].(string)
	refresh, _ := pair["refreshToken"].(string)
	first := wantAMR(t, "password and TOTP", mfaAccess, auth.AMRPassword, auth.AMROTP)

	time.Sleep(1100 * time.Millisecond) // a re-stamped auth_time would show
	rotated := invoke(t, app, http.MethodPost, "/auth/refresh", bearer, nil, `{"refreshToken":"`+refresh+`"}`)
	if rotated.StatusCode != http.StatusOK {
		t.Fatalf("refresh status = %d (body %s)", rotated.StatusCode, rotated.Body)
	}
	again, _ := decodeBody(t, rotated)["accessToken"].(string)
	second := wantAMR(t, "after refresh", again, auth.AMRPassword, auth.AMROTP)
	if second[auth.ClaimAuthTime] != first[auth.ClaimAuthTime] {
		t.Fatalf("refresh moved auth_time from %v to %v", first[auth.ClaimAuthTime], second[auth.ClaimAuthTime])
	}
	if second["iat"] == first["iat"] {
		t.Fatal("the refreshed token kept iat, so the auth_time check proves nothing")
	}
}

func TestAccessTokensCarryAMR(t *testing.T) {
	t.Parallel()
	driveAMR(t, newTestApp(t, baseEnv()), "amr-memory@example.test")
}

func TestDynamoDBAccessTokensCarryAMR(t *testing.T) {
	endpoint, ok := localDynamoDBEndpoint()
	if !ok {
		t.Skip("DYNAMODB_ENDPOINT is not set; start DynamoDB Local and set it to run this end-to-end test")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_REGION", "us-east-1")

	ctx := context.Background()
	table := "authtest_cmd_amr_" + randomSuffix(t)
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
	driveAMR(t, app, "amr-dynamodb@example.test")
}
