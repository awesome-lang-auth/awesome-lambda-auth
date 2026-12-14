package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
	awsintegration "github.com/nik2208/awesome-lambda-auth/internal/integration/aws"
	ddbstore "github.com/nik2208/awesome-lambda-auth/internal/store/dynamodb"
)

// Native sign-in (TourismApp U1a): POST <prefix>/oauth/{provider}/native,
// driven through the deployed Lambda path. The core's own conformance suite
// covers the route on its four adapters; what is pinned here is this
// product's half — the oauth.providers.<name>.native block, its validation and
// RS-11, the wiring into the core, and the DynamoDB pending-links store, which
// must keep the core's spent-token record re-readable.
//
// The identity provider is an httptest server publishing one RSA key as a
// JWKS, reached over plain http on loopback for the reason oauth_test.go gives
// for the redirect flow's endpoints; it is a generic provider because the
// built-in google one points at Google's real keys and refuses an override.

const (
	nativeTestIssuer   = "https://idp.example.test"
	nativeTestAudience = "acme-android.apps.example.test"
	nativeTestKid      = "acme-k1"
	nativeTestNonce    = "raw-nonce-0123456789abcdef-lambda"
)

var (
	nativeTestKeyOnce sync.Once
	nativeTestKey     *rsa.PrivateKey
	nativeTestRogue   *rsa.PrivateKey
)

type fakeNativeIssuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	// rogue is never published: what a forger signs with.
	rogue *rsa.PrivateKey
}

func newFakeNativeIssuer(t *testing.T) *fakeNativeIssuer {
	t.Helper()
	nativeTestKeyOnce.Do(func() {
		var err error
		if nativeTestKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if nativeTestRogue, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	jwk, err := auth.NewRSAJWK(&nativeTestKey.PublicKey, nativeTestKid)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(auth.JWKS{Keys: []auth.JWK{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	i := &fakeNativeIssuer{key: nativeTestKey, rogue: nativeTestRogue}
	i.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(i.srv.Close)
	return i
}

func nativeNonceHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// claims is a valid id token for the provider account the redirect-flow tests
// use (sub acme-7, testOAuthEmail). jti makes every token distinct.
func (i *fakeNativeIssuer) claims() map[string]any {
	now := time.Now()
	jti := make([]byte, 8)
	if _, err := rand.Read(jti); err != nil {
		panic(err)
	}
	return map[string]any{
		"jti":            hex.EncodeToString(jti),
		"iss":            nativeTestIssuer,
		"aud":            nativeTestAudience,
		"sub":            "acme-7",
		"email":          testOAuthEmail,
		"email_verified": true,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"nonce":          nativeNonceHash(nativeTestNonce),
	}
}

func (i *fakeNativeIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	token, err := auth.BuildRS256JWT(i.key, nativeTestKid, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// nativeDoc is oauthDoc with the generic provider accepting native sign-in
// from the fake issuer.
func nativeDoc(p *fakeOAuthProvider, i *fakeNativeIssuer) map[string]any {
	doc := oauthDoc(p)
	providerDoc(doc, testProvider)["native"] = map[string]any{
		"audiences": []any{nativeTestAudience},
		"issuers":   []any{nativeTestIssuer},
		"jwksUrl":   i.srv.URL + "/certs",
	}
	return doc
}

// nativeSignIn posts a token the way a native app does: bearer delivery, no
// cookies.
func nativeSignIn(t *testing.T, app *App, idToken, nonce string) (int, map[string]any) {
	t.Helper()
	body := fmt.Sprintf(`{"idToken":%q,"nonce":%q}`, idToken, nonce)
	resp := invoke(t, app, http.MethodPost, "/auth/oauth/"+testProvider+"/native",
		jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer), nil, body)
	if len(resp.Cookies) > 0 {
		t.Errorf("a bearer-mode native sign-in set cookies: %v", resp.Cookies)
	}
	return resp.StatusCode, decodeBody(t, resp)
}

func TestNativeSignInExchangesAProviderIDTokenForABearerPair(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	stores := newOAuthStores()
	app := newOAuthApp(t, nativeDoc(p, i), stores)

	status, body := nativeSignIn(t, app, i.sign(t, i.claims()), nativeTestNonce)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, body)
	}
	access, _ := body["accessToken"].(string)
	if access == "" || body["refreshToken"] == nil {
		t.Fatalf("body = %v, want the bearer pair", body)
	}
	wantAMR(t, "native sign-in", access, auth.AMROAuth)
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	if me["email"] != testOAuthEmail {
		t.Errorf("/me = %v, want the token's address", me)
	}
	if link, err := stores.users.LinkedAccounts().FindByProvider(context.Background(), testProvider, "acme-7"); err != nil || link.UserID != me["id"] {
		t.Errorf("link = %+v (%v), want the provider account bound to the new account", link, err)
	}
}

// The four refusals the plan names (gantt G01.54), through the Lambda path.
func TestNativeSignInRefusesWhatThePlanNames(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	stores := newOAuthStores()
	app := newOAuthApp(t, nativeDoc(p, i), stores)

	for _, tc := range []struct {
		name  string
		token func() string
		nonce string
		code  string
	}{
		{"wrong aud", func() string {
			c := i.claims()
			c["aud"] = "someone-else.apps.example.test"
			return i.sign(t, c)
		}, nativeTestNonce, auth.CodeOAuthIDTokenInvalid},
		{"expired", func() string {
			c := i.claims()
			c["iat"], c["exp"] = time.Now().Add(-2*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
			return i.sign(t, c)
		}, nativeTestNonce, auth.CodeOAuthIDTokenInvalid},
		{"nonce mismatch", func() string { return i.sign(t, i.claims()) }, "another-raw-nonce-0123456789abcdef", auth.CodeOAuthNonceMismatch},
		{"unknown kid", func() string {
			token, err := auth.BuildRS256JWT(i.rogue, "not-published", i.claims())
			if err != nil {
				t.Fatal(err)
			}
			return token
		}, nativeTestNonce, auth.CodeOAuthIDTokenInvalid},
	} {
		status, body := nativeSignIn(t, app, tc.token(), tc.nonce)
		if status != http.StatusUnauthorized || body["code"] != tc.code {
			t.Errorf("%s: %d %v, want 401 %s", tc.name, status, body, tc.code)
		}
	}
	if _, err := stores.users.LinkedAccounts().FindByProvider(context.Background(), testProvider, "acme-7"); err == nil {
		t.Error("a refused token left a link behind")
	}
}

// An existing account holding the address is linked only per the conflict
// policy, the realm default: 409, nothing linked, the conflict stashed; the
// emailed proof (link-request, link-verify) links it, and the next native
// sign-in is the holder's.
func TestNativeSignInConflictLinksOnlyThroughTheEmailedProof(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	rec := newWebhookReceiver(t)
	stores := newOAuthStores()
	app, err := New(context.Background(), Options{
		Getenv:     envFunc(webhookEnv(oauthEnv(t, nativeDoc(p, i)), rec.srv.URL)),
		Logger:     discardLogger(),
		Stores:     stores.factory(),
		HTTPClient: rec.srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(app.Close)
	holderID := registerAccount(t, app, testOAuthEmail)

	status, body := nativeSignIn(t, app, i.sign(t, i.claims()), nativeTestNonce)
	if status != http.StatusConflict || body["code"] != auth.CodeOAuthAccountConflict ||
		body["provider"] != testProvider || body["email"] != testOAuthEmail {
		t.Fatalf("native sign-in on a held address = %d %v, want 409 OAUTH_ACCOUNT_CONFLICT with provider and email", status, body)
	}
	if _, err := stores.users.LinkedAccounts().FindByProvider(context.Background(), testProvider, "acme-7"); err == nil {
		t.Fatal("the conflict linked the provider account")
	}

	// A native app has no browser cookie jar: it sends the double-submit pair
	// itself, which is all POST /link-request's manual check compares.
	const csrf = "native-app-csrf-0123456789"
	headers := jsonHeaders("X-CSRF-Token", csrf)
	jar := []string{"csrf-token=" + csrf}
	before := len(rec.deliveries())
	resp := invoke(t, app, http.MethodPost, "/auth/link-request", headers, jar,
		fmt.Sprintf(`{"email":%q,"provider":%q}`, testOAuthEmail, testProvider))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("link-request = %d (body %s)", resp.StatusCode, resp.Body)
	}
	got := rec.deliveries()[before:]
	if len(got) != 1 {
		t.Fatalf("%d deliveries for one link-request, want one", len(got))
	}
	var link auth.AccountLinkDelivery
	if err := json.Unmarshal(got[0].request.Delivery, &link); err != nil {
		t.Fatalf("decode the delivery: %v", err)
	}
	if link.UserID != holderID {
		t.Fatalf("the link mail names %q, want the holder %q", link.UserID, holderID)
	}
	verify := invoke(t, app, http.MethodPost, "/auth/link-verify", jsonHeaders(), nil, fmt.Sprintf(`{"token":%q}`, link.Token))
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("link-verify = %d (body %s)", verify.StatusCode, verify.Body)
	}

	status, body = nativeSignIn(t, app, i.sign(t, i.claims()), nativeTestNonce)
	if status != http.StatusOK {
		t.Fatalf("native sign-in after the link = %d %v, want 200", status, body)
	}
	access, _ := body["accessToken"].(string)
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	if me["id"] != holderID {
		t.Errorf("after the link the native sign-in is %v, want the holder %s", me["id"], holderID)
	}
}

func TestNativeSignInSpendsATokenOnce(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	app := newOAuthApp(t, nativeDoc(p, i), newOAuthStores())
	driveNativeReplay(t, app, i)
}

// driveNativeReplay presents one token three times: the first signs in, the
// second and the third are replays. The third is what catches a store that
// consumes the record when it is read. Then the same token with its signature
// re-spelled, two ways that decode to the same bytes and verify: the record is
// keyed on the signing input, so these are replays too.
func driveNativeReplay(t *testing.T, app *App, i *fakeNativeIssuer) {
	t.Helper()
	token := i.sign(t, i.claims())
	if status, body := nativeSignIn(t, app, token, nativeTestNonce); status != http.StatusOK {
		t.Fatalf("first presentation = %d %v, want 200", status, body)
	}
	for n := 2; n <= 3; n++ {
		if status, body := nativeSignIn(t, app, token, nativeTestNonce); status != http.StatusUnauthorized || body["code"] != auth.CodeOAuthIDTokenReplayed {
			t.Fatalf("presentation %d = %d %v, want 401 OAUTH_ID_TOKEN_REPLAYED", n, status, body)
		}
	}
	for name, variant := range respelledSignatures(t, token) {
		if status, body := nativeSignIn(t, app, variant, nativeTestNonce); status != http.StatusUnauthorized || body["code"] != auth.CodeOAuthIDTokenReplayed {
			t.Fatalf("%s = %d %v, want 401 OAUTH_ID_TOKEN_REPLAYED", name, status, body)
		}
	}
}

// respelledSignatures returns the token with its signature segment spelled
// differently but decoding to the same bytes: the unused low bit of the last
// base64url character flipped (an RSA-2048 signature leaves four), and a line
// feed in the middle. It checks both really are the same signature, so the
// replay cases cannot pass by testing nothing.
func respelledSignatures(t *testing.T, token string) map[string]string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	dot := strings.LastIndexByte(token, '.')
	sig := token[dot+1:]
	idx := strings.IndexByte(alphabet, sig[len(sig)-1])
	if idx < 0 {
		t.Fatalf("signature does not end in a base64url character: %q", sig)
	}
	out := map[string]string{
		"low bit of the last signature character flipped": token[:len(token)-1] + string(alphabet[idx^1]),
		"line feed inside the signature":                  token[:dot+1] + sig[:len(sig)/2] + "\n" + sig[len(sig)/2:],
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	for name, variant := range out {
		got, err := base64.RawURLEncoding.DecodeString(variant[dot+1:])
		if variant == token || err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: not a re-spelling of the same signature (%v)", name, err)
		}
	}
	return out
}

// TestDynamoDBNativeSignInSpendsATokenOnce runs the replay case on the
// DynamoDB driver. The spent-token record lives in the pending-links store,
// whose single-use namespaces are consumed on read; this one must not be. It
// also catches a store that reports a missing record with anything but the
// core's ErrPendingLinkNotFound: the first presentation would answer 500.
func TestDynamoDBNativeSignInSpendsATokenOnce(t *testing.T) {
	endpoint, ok := localDynamoDBEndpoint()
	if !ok {
		t.Skip("DYNAMODB_ENDPOINT is not set; start DynamoDB Local and set it to run this end-to-end test")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_REGION", "us-east-1")

	ctx := context.Background()
	table := "authtest_cmd_native_" + randomSuffix(t)
	client, err := awsintegration.NewDynamoDBClient(ctx, awsintegration.DynamoDBOptions{Region: "us-east-1", Endpoint: endpoint})
	if err != nil {
		t.Skipf("cannot build a DynamoDB client for %s: %v", endpoint, err)
	}
	if err := ddbstore.CreateTable(ctx, client, table); err != nil {
		t.Skipf("cannot create %s at %s: %v", table, endpoint, err)
	}
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	app, err := New(ctx, Options{
		Getenv: envFunc(oauthEnv(t, nativeDoc(p, i),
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
	driveNativeReplay(t, app, i)
}

// ── configuration ────────────────────────────────────────────────────────────

func TestNativeAudiencesWithoutPendingLinksRefuseToStart(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	_, err := New(context.Background(), Options{
		Getenv: envFunc(oauthEnvWithoutStores(t, nativeDoc(p, i), "AWESOME_AUTH_STORES_ENABLE_LINKED_ACCOUNTS", "true")),
		Logger: discardLogger(),
		Stores: newOAuthStores().factory(),
	})
	if err == nil {
		t.Fatal("native audiences with the pending-links store off were accepted, so the route would answer 501")
	}
	for _, want := range []string{"oauth.providers." + testProvider + ".native.audiences", "stores.enable.pendingLinks", "RS-11"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not mention %q:\n%v", want, err)
		}
	}
}

func TestNativeTermsAreValidated(t *testing.T) {
	t.Parallel()
	p, i := newFakeOAuthProvider(t), newFakeNativeIssuer(t)
	for _, tc := range []struct {
		name string
		edit func(doc map[string]any)
		want string
	}{
		{"a generic provider without a keys URL", func(doc map[string]any) {
			delete(providerDoc(doc, testProvider)["native"].(map[string]any), "jwksUrl")
		}, "oauth.providers.acme.native.jwksUrl"},
		{"a generic provider without an issuer", func(doc map[string]any) {
			delete(providerDoc(doc, testProvider)["native"].(map[string]any), "issuers")
		}, "oauth.providers.acme.native.issuers"},
		{"an empty client id", func(doc map[string]any) {
			providerDoc(doc, testProvider)["native"].(map[string]any)["audiences"] = []any{nativeTestAudience, " "}
		}, "oauth.providers.acme.native.audiences[1]"},
		{"google with its keys overridden", func(doc map[string]any) {
			providerDoc(doc, "google")["clientId"] = "web.apps.googleusercontent.com"
			providerDoc(doc, "google")["callbackUrl"] = "https://auth.example.test/auth/oauth/google/callback"
			providerDoc(doc, "google")["native"] = map[string]any{"audiences": []any{"android.apps.googleusercontent.com"}, "jwksUrl": i.srv.URL + "/certs"}
		}, "oauth.providers.google.native.jwksUrl"},
		{"google with its issuers overridden", func(doc map[string]any) {
			providerDoc(doc, "google")["clientId"] = "web.apps.googleusercontent.com"
			providerDoc(doc, "google")["callbackUrl"] = "https://auth.example.test/auth/oauth/google/callback"
			providerDoc(doc, "google")["native"] = map[string]any{"audiences": []any{"android.apps.googleusercontent.com"}, "issuers": []any{"https://evil.example.test"}}
		}, "oauth.providers.google.native.issuers"},
		{"github, which issues no id token", func(doc map[string]any) {
			providerDoc(doc, "github")["clientId"] = "gh-client"
			providerDoc(doc, "github")["callbackUrl"] = "https://auth.example.test/auth/oauth/github/callback"
			providerDoc(doc, "github")["native"] = map[string]any{"audiences": []any{"gh-client"}}
		}, "oauth.providers.github.native.audiences"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := nativeDoc(p, i)
			tc.edit(doc)
			_, err := New(context.Background(), Options{
				Getenv: envFunc(oauthEnv(t, doc, "AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET", "google-secret", "AWESOME_AUTH_OAUTH_GITHUB_CLIENT_SECRET", "github-secret")),
				Logger: discardLogger(),
				Stores: newOAuthStores().factory(),
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal naming %s", err, tc.want)
			}
		})
	}
}

// The google preset needs only the audiences: its issuers and keys are
// Google's, from the core.
func TestGoogleNativeSignInTakesThePresetsTerms(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"schemaVersion": 1,
		"email":         map[string]any{"siteUrls": []any{testSiteURL}},
		"oauth": map[string]any{"providers": map[string]any{"google": map[string]any{
			"clientId":    "web.apps.googleusercontent.com",
			"callbackUrl": "https://auth.example.test/auth/oauth/google/callback",
			"native":      map[string]any{"audiences": []any{"web.apps.googleusercontent.com", "android.apps.googleusercontent.com"}},
		}}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.ParseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(context.Background(), config.Options{
		Document: document,
		Getenv: envFunc(with(baseEnv(),
			"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET", "google-secret",
			"AWESOME_AUTH_STORES_ENABLE_LINKED_ACCOUNTS", "true",
			"AWESOME_AUTH_STORES_ENABLE_PENDING_LINKS", "true",
		)),
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	providers, err := oauthProviders(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 1 {
		t.Fatalf("providers = %v", providers)
	}
	g := providers[0]
	if strings.Join(g.NativeAudiences, ",") != "web.apps.googleusercontent.com,android.apps.googleusercontent.com" {
		t.Errorf("NativeAudiences = %v, want the document's", g.NativeAudiences)
	}
	preset := auth.GoogleProvider("", "", "")
	if g.NativeJWKSURL != preset.NativeJWKSURL || strings.Join(g.NativeIssuers, ",") != strings.Join(preset.NativeIssuers, ",") {
		t.Errorf("native terms = %v %q, want the preset's %v %q", g.NativeIssuers, g.NativeJWKSURL, preset.NativeIssuers, preset.NativeJWKSURL)
	}
	if nativeProviderNames(providers)[0] != "google" {
		t.Errorf("nativeProviderNames = %v", nativeProviderNames(providers))
	}
}
