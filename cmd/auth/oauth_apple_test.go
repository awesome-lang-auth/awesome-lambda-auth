package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"

	"github.com/nik2208/awesome-lambda-auth/internal/config"
	awsintegration "github.com/nik2208/awesome-lambda-auth/internal/integration/aws"
	ddbstore "github.com/nik2208/awesome-lambda-auth/internal/store/dynamodb"
)

// Sign in with Apple (TourismApp U1b): oauth.providers.apple, driven through
// the deployed Lambda path. The core's own tests cover the preset, the client
// secret and the revocation on its memory stores; what is pinned here is this
// product's half — the apple block (teamId, keyId, the secret-tagged
// privateKey), its validation and RS-11, the wiring into the core, the
// cold-start log of a revocation that failed, and the DynamoDB link item that
// keeps the refresh token.
//
// Apple is never called. fakeAppleID serves Apple's three REST endpoints —
// /auth/keys, /auth/token, /auth/revoke — on loopback and checks every client
// secret against the public half of a P-256 key generated for the run, the way
// Apple checks it against the developer's .p8 key. The preset's endpoints are
// fixed (validate.go refuses an override on a built-in name), so the tests
// reach the fake through Options.OAuthEndpoints. The identity tokens are the
// shape Apple documents: iss https://appleid.apple.com, aud the bundle id or
// the Services ID, email_verified and is_private_email as strings, a relay
// address at privaterelay.appleid.com.

const (
	appleTeamID    = "TEAM123456"
	appleKeyID     = "KEY1234567"
	appleBundleID  = "com.example.capsule"
	appleServiceID = "com.example.capsule.web"
	appleKid       = "apple-k1"
	appleNonce     = "raw-apple-nonce-0123456789abcdef-lambda"
	appleRelay     = "q7xk2mz9pd@privaterelay.appleid.com"
)

// The P-256 key standing in for the developer's .p8 key, generated once per
// test binary. Apple's id-token keys are RSA: the fake reuses the native
// tests' RSA key (newFakeNativeIssuer), which costs tens of milliseconds to
// generate.
var (
	appleKeysOnce sync.Once
	appleEC       *ecdsa.PrivateKey
)

type fakeAppleID struct {
	t   *testing.T
	srv *httptest.Server
	iss *fakeNativeIssuer
	pub *ecdsa.PublicKey

	mu           sync.Mutex
	codes        map[string][2]string // code -> subject, client
	revokes      []url.Values
	revokeStatus int
}

func newFakeAppleID(t *testing.T) *fakeAppleID {
	t.Helper()
	iss := newFakeNativeIssuer(t) // one RSA key published under nativeTestKid
	appleKeysOnce.Do(func() {
		var err error
		if appleEC, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
	})
	f := &fakeAppleID{t: t, iss: iss, pub: &appleEC.PublicKey, codes: map[string][2]string{}}
	jwk, err := auth.NewRSAJWK(&iss.key.PublicKey, appleKid)
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := json.Marshal(auth.JWKS{Keys: []auth.JWK{jwk}})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	mux.HandleFunc("POST /auth/token", f.token)
	mux.HandleFunc("POST /auth/revoke", f.revoke)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// endpoints is Options.OAuthEndpoints for this fake.
func (f *fakeAppleID) endpoints(p *auth.OAuthProvider) {
	if p.Name != "apple" {
		return
	}
	p.NativeJWKSURL = f.srv.URL + "/auth/keys"
	p.TokenURL = f.srv.URL + "/auth/token"
	p.RevokeURL = f.srv.URL + "/auth/revoke"
}

// clientAuthenticated is Apple's check of a client secret.
func (f *fakeAppleID) clientAuthenticated(form url.Values) error {
	parts := strings.Split(form.Get("client_secret"), ".")
	if len(parts) != 3 {
		return errors.New("not a JWS")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return errors.New("not a raw ES256 signature")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(f.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("bad signature")
	}
	var header, claims map[string]any
	for i, out := range []*map[string]any{&header, &claims} {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[i])
		if err := json.Unmarshal(raw, out); err != nil {
			return err
		}
	}
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if header["alg"] != "ES256" || header["kid"] != appleKeyID || claims["iss"] != appleTeamID ||
		claims["aud"] != "https://appleid.apple.com" || claims["sub"] != form.Get("client_id") ||
		int64(exp) <= time.Now().Unix() || exp-iat > 15777000 {
		return fmt.Errorf("client secret refused: %v %v", header, claims)
	}
	return nil
}

func (f *fakeAppleID) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.clientAuthenticated(r.PostForm); err != nil {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	issued, ok := f.codes[r.PostForm.Get("code")]
	if !ok || issued[1] != r.PostForm.Get("client_id") || r.PostForm.Get("grant_type") != "authorization_code" {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	delete(f.codes, r.PostForm.Get("code"))
	now := time.Now()
	idToken, err := auth.BuildRS256JWT(f.iss.key, appleKid, map[string]any{
		"iss": auth.AppleIssuer, "aud": issued[1], "sub": issued[0],
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		f.t.Error(err)
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token": "a-" + issued[0], "token_type": "Bearer", "expires_in": 3600,
		"refresh_token": "apple-refresh-" + r.PostForm.Get("code"), "id_token": idToken,
	})
}

func (f *fakeAppleID) revoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokes = append(f.revokes, r.PostForm)
	if f.revokeStatus != 0 {
		w.WriteHeader(f.revokeStatus)
		return
	}
	if err := f.clientAuthenticated(r.PostForm); err != nil {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (f *fakeAppleID) issueCode(sub, client string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	code := fmt.Sprintf("c%d%s", len(f.codes), randomSuffix(f.t))
	f.codes[code] = [2]string{sub, client}
	return code
}

func (f *fakeAppleID) revokeRequests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.revokes...)
}

func (f *fakeAppleID) setRevokeStatus(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeStatus = status
}

// idToken signs an Apple identity token for sub; edit changes the claims.
func (f *fakeAppleID) idToken(sub string, edit func(map[string]any)) string {
	f.t.Helper()
	now := time.Now()
	c := map[string]any{
		"iss": auth.AppleIssuer, "aud": appleBundleID, "sub": sub,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"nonce": nativeNonceHash(appleNonce), "nonce_supported": true,
		"c_hash": randomSuffix(f.t), "auth_time": now.Unix(),
		"email": "apple-person@example.test", "email_verified": "true", "is_private_email": "false",
	}
	if edit != nil {
		edit(c)
	}
	token, err := auth.BuildRS256JWT(f.iss.key, appleKid, c)
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

// appleP8Escaped is the run's key as a .p8 PEM with its line breaks escaped,
// the way it arrives when stored in one environment variable.
func appleP8Escaped(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(appleEC)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "\n", `\n`)
}

func appleDoc() map[string]any {
	return map[string]any{
		"schemaVersion": 1,
		"email":         map[string]any{"siteUrls": []any{testSiteURL}},
		"oauth": map[string]any{
			"providers": map[string]any{
				"apple": map[string]any{
					"clientId":    appleServiceID,
					"callbackUrl": "https://auth.example.test/auth/oauth/apple/callback",
					"teamId":      appleTeamID,
					"keyId":       appleKeyID,
					"native":      map[string]any{"audiences": []any{appleBundleID, appleServiceID}},
				},
			},
		},
	}
}

func appleEnv(t *testing.T, doc map[string]any, extra ...string) map[string]string {
	t.Helper()
	return oauthEnv(t, doc, append([]string{"AWESOME_AUTH_OAUTH_APPLE_PRIVATE_KEY", appleP8Escaped(t)}, extra...)...)
}

func newAppleApp(t *testing.T, f *fakeAppleID, stores StoreFactory, log *slog.Logger, extra ...string) *App {
	t.Helper()
	if log == nil {
		log = discardLogger()
	}
	app, err := New(context.Background(), Options{
		Getenv:         envFunc(appleEnv(t, appleDoc(), extra...)),
		Logger:         log,
		Stores:         stores,
		OAuthEndpoints: f.endpoints,
		RateLimitClock: frozenRateLimitClock,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(app.Close)
	return app
}

// appleSignIn posts what the iOS app posts after Sign in with Apple: the
// identity token, the raw nonce, and optionally the authorization code and the
// name from the first authorization.
func appleSignIn(t *testing.T, app *App, body map[string]any) (int, map[string]any) {
	t.Helper()
	if body["nonce"] == nil {
		body["nonce"] = appleNonce
	}
	raw, _ := json.Marshal(body)
	resp := invoke(t, app, http.MethodPost, "/auth/oauth/apple/native",
		jsonHeaders(auth.AuthStrategyHeader, auth.AuthStrategyBearer), nil, string(raw))
	return resp.StatusCode, decodeBody(t, resp)
}

func TestAppleIDTokenSignsInThroughTheLambda(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	app := newAppleApp(t, f, newOAuthStores().factory(), nil)

	status, body := appleSignIn(t, app, map[string]any{
		"idToken":   f.idToken("001234.aaaa.0001", nil),
		"givenName": "Anna", "familyName": "Rossi",
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %v)", status, body)
	}
	access, _ := body["accessToken"].(string)
	wantAMR(t, "apple sign-in", access, auth.AMROAuth)
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	if me["email"] != "apple-person@example.test" || me["firstName"] != "Anna" || me["lastName"] != "Rossi" {
		t.Errorf("/me = %v, want the token's address and the first authorization's name", me)
	}

	// GET /oauth/apple is not offered: Apple's browser answer is a form_post.
	if resp := invoke(t, app, http.MethodGet, "/auth/oauth/apple", jsonHeaders(), nil, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /auth/oauth/apple = %d, want the 404 not-configured stub", resp.StatusCode)
	}
}

// The realm default requires a provider-verified address. Apple's relay
// address arrives with email_verified and is_private_email as the strings
// "true": it is the account's verified address.
func TestApplePrivateRelayAddressThroughTheLambda(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	app := newAppleApp(t, f, newOAuthStores().factory(), nil)
	status, body := appleSignIn(t, app, map[string]any{
		"idToken": f.idToken("001234.relay.0002", func(c map[string]any) {
			c["email"], c["is_private_email"] = appleRelay, "true"
		}),
	})
	if status != http.StatusOK {
		t.Fatalf("relay sign-in = %d %v, want 200", status, body)
	}
	access, _ := body["accessToken"].(string)
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	if me["email"] != appleRelay || me["isEmailVerified"] != true {
		t.Errorf("/me = %v, want the relay address, verified", me)
	}
}

func TestAppleAccountDeletionRevokesTheGrantOnce(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	stores := newOAuthStores()
	app := newAppleApp(t, f, stores.factory(), nil)
	driveAppleDeletion(t, app, f, stores.users.LinkedAccounts())
}

// driveAppleDeletion signs in with a code, deletes the account and checks the
// revoke endpoint saw exactly one well-formed request for the kept token.
func driveAppleDeletion(t *testing.T, app *App, f *fakeAppleID, links auth.LinkedAccountStore) {
	t.Helper()
	sub := "001234.delete." + randomSuffix(t)
	code := f.issueCode(sub, appleBundleID)
	status, body := appleSignIn(t, app, map[string]any{"idToken": f.idToken(sub, nil), "authorizationCode": code})
	if status != http.StatusOK {
		t.Fatalf("sign-in = %d %v", status, body)
	}
	link, err := links.FindByProvider(context.Background(), "apple", sub)
	if err != nil || link.RevocationToken != "apple-refresh-"+code || link.RevocationClientID != appleBundleID {
		t.Fatalf("link = %+v (%v), want the refresh token kept under the bundle id", link, err)
	}
	access, _ := body["accessToken"].(string)
	before := len(f.revokeRequests())
	if del := invoke(t, app, http.MethodDelete, "/auth/account", bearer(access), nil, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /auth/account = %d (body %s)", del.StatusCode, del.Body)
	}
	got := f.revokeRequests()[before:]
	if len(got) != 1 {
		t.Fatalf("revoke endpoint called %d times for one deletion, want exactly once", len(got))
	}
	if got[0].Get("token") != "apple-refresh-"+code || got[0].Get("client_id") != appleBundleID || got[0].Get("token_type_hint") != "refresh_token" {
		t.Fatalf("revoke form = %v", got[0])
	}
	if err := f.clientAuthenticated(got[0]); err != nil {
		t.Fatalf("Apple would refuse the revocation's client secret: %v", err)
	}
	if _, err := links.FindByProvider(context.Background(), "apple", sub); err == nil {
		t.Fatal("the link survived the deletion")
	}
	if me := invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""); me.StatusCode == http.StatusOK {
		t.Fatal("the deleted account still answers /me")
	}
}

func TestAppleRevocationFailureIsLoggedAndTheDeletionStands(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	f.setRevokeStatus(http.StatusServiceUnavailable)
	var logs bytes.Buffer
	var mu sync.Mutex
	app := newAppleApp(t, f, newOAuthStores().factory(), newLogger(&lockedWriter{w: &logs, mu: &mu}, slog.LevelWarn))
	sub := "001234.fail." + randomSuffix(t)
	code := f.issueCode(sub, appleBundleID)
	_, body := appleSignIn(t, app, map[string]any{"idToken": f.idToken(sub, nil), "authorizationCode": code})
	access, _ := body["accessToken"].(string)
	if del := invoke(t, app, http.MethodDelete, "/auth/account", bearer(access), nil, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /auth/account = %d, want the deletion to stand", del.StatusCode)
	}
	if n := len(f.revokeRequests()); n != 1 {
		t.Fatalf("revoke attempted %d times, want once", n)
	}
	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if !strings.Contains(out, "oauth grant not revoked on account deletion") || !strings.Contains(out, sub) {
		t.Fatalf("no warning naming the grant in the log:\n%s", out)
	}
	if strings.Contains(out, "apple-refresh-") {
		t.Fatalf("the log carries the refresh token:\n%s", out)
	}
}

// A key Apple does not know (the wrong .p8 for keyId) never shows on the
// id-token sign-in, which needs no client secret. The code exchange is where it
// shows: the sign-in succeeds, and the refusal is logged, without the code.
func TestAppleCodeExchangeFailureIsLogged(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	var logs bytes.Buffer
	var mu sync.Mutex
	app := newAppleApp(t, f, newOAuthStores().factory(), newLogger(&lockedWriter{w: &logs, mu: &mu}, slog.LevelWarn))
	sub := "001234.badcode." + randomSuffix(t)
	status, body := appleSignIn(t, app, map[string]any{"idToken": f.idToken(sub, nil), "authorizationCode": "code-apple-never-issued"})
	if status != http.StatusOK {
		t.Fatalf("sign-in = %d %v, want 200: the id token proved the identity", status, body)
	}
	mu.Lock()
	out := logs.String()
	mu.Unlock()
	if !strings.Contains(out, "oauth authorization code not exchanged") || !strings.Contains(out, sub) {
		t.Fatalf("no warning naming the sign-in:\n%s", out)
	}
	if strings.Contains(out, "code-apple-never-issued") {
		t.Fatalf("the log carries the code:\n%s", out)
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// The same deletion on DynamoDB Local: the refresh token is on the link item
// the deletion reads.
func TestDynamoDBAppleAccountDeletionRevokesTheGrantOnce(t *testing.T) {
	f := newFakeAppleID(t)
	app, store := newDynamoDBAppleApp(t, f)
	driveAppleDeletion(t, app, f, store.LinkedAccounts())
}

// newDynamoDBAppleApp is newAppleApp on a fresh table in DynamoDB Local, and
// the store over that table. It skips without DYNAMODB_ENDPOINT.
func newDynamoDBAppleApp(t *testing.T, f *fakeAppleID, extra ...string) (*App, *ddbstore.Store) {
	t.Helper()
	endpoint, ok := localDynamoDBEndpoint()
	if !ok {
		t.Skip("DYNAMODB_ENDPOINT is not set; start DynamoDB Local and set it to run this end-to-end test")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "local")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
	t.Setenv("AWS_REGION", "us-east-1")

	ctx := context.Background()
	table := "authtest_cmd_apple_" + randomSuffix(t)
	client, err := awsintegration.NewDynamoDBClient(ctx, awsintegration.DynamoDBOptions{Region: "us-east-1", Endpoint: endpoint})
	if err != nil {
		t.Skipf("cannot build a DynamoDB client for %s: %v", endpoint, err)
	}
	if err := ddbstore.CreateTable(ctx, client, table); err != nil {
		t.Skipf("cannot create %s at %s: %v", table, endpoint, err)
	}
	app := newAppleApp(t, f, nil, nil, append([]string{
		"AWESOME_AUTH_STORES_DRIVER", config.StoreDriverDynamoDB,
		"AWESOME_AUTH_STORES_CONNECTION_TABLE_NAME", table,
		"AWESOME_AUTH_STORES_CONNECTION_REGION", "us-east-1",
		"AWESOME_AUTH_STORES_CONNECTION_ENDPOINT", endpoint,
	}, extra...)...)
	store, err := ddbstore.New(client, ddbstore.Options{TableName: table})
	if err != nil {
		t.Fatal(err)
	}
	return app, store
}

// ── the admin deletion (erasure through admin.machineAccess) ────────────────

// appleAdminEnv turns the console on, entered by the identity service on its
// IAM role (admin.machineAccess), with admin.deleteUserRevokesProviderGrants
// as given.
func appleAdminEnv(revoke bool) []string {
	return []string{
		"AWESOME_AUTH_ADMIN_ENABLED", "true",
		"AWESOME_AUTH_ADMIN_ACCESS_POLICY", config.AdminAccessPolicyIsAdmin,
		"AWESOME_AUTH_ADMIN_MACHINE_ACCESS_IAM_PRINCIPALS", testMachineRole,
		"AWESOME_AUTH_ADMIN_DELETE_USER_REVOKES_PROVIDER_GRANTS", fmt.Sprint(revoke),
		"AWESOME_AUTH_RATE_LIMIT_ENABLED", "false",
	}
}

// driveAppleAdminDeletion signs in with a code, has the identity service
// delete the user through DELETE /admin/api/users/{id}, and checks the revoke
// endpoint saw exactly one well-formed request when revoke is set and none
// otherwise; a retry of the same call revokes nothing more. linkGone is what
// the store does to the link either way.
func driveAppleAdminDeletion(t *testing.T, app *App, f *fakeAppleID, links auth.LinkedAccountStore, revoke, linkGone bool) {
	t.Helper()
	sub := "001234.admin." + randomSuffix(t)
	code := f.issueCode(sub, appleBundleID)
	status, body := appleSignIn(t, app, map[string]any{"idToken": f.idToken(sub, nil), "authorizationCode": code})
	if status != http.StatusOK {
		t.Fatalf("sign-in = %d %v", status, body)
	}
	if link, err := links.FindByProvider(context.Background(), "apple", sub); err != nil || link.RevocationToken != "apple-refresh-"+code {
		t.Fatalf("link = %+v (%v), want the refresh token kept", link, err)
	}
	access, _ := body["accessToken"].(string)
	me := decodeBody(t, invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""))
	userID, _ := me["id"].(string)
	if userID == "" {
		t.Fatalf("/me = %v, want the user's id", me)
	}

	before := len(f.revokeRequests())
	path := "/admin/api/users/" + userID
	if del := invokeIAM(t, app, http.MethodDelete, path, jsonHeaders(), testMachineCaller, ""); del.StatusCode != http.StatusOK {
		t.Fatalf("DELETE %s as the identity service = %d (body %s)", path, del.StatusCode, del.Body)
	}
	got := f.revokeRequests()[before:]
	if !revoke {
		if len(got) != 0 {
			t.Fatalf("revoke endpoint called %d times without admin.deleteUserRevokesProviderGrants, want 0", len(got))
		}
	} else {
		if len(got) != 1 {
			t.Fatalf("revoke endpoint called %d times for one deletion, want exactly once", len(got))
		}
		if got[0].Get("token") != "apple-refresh-"+code || got[0].Get("client_id") != appleBundleID || got[0].Get("token_type_hint") != "refresh_token" {
			t.Fatalf("revoke form = %v", got[0])
		}
		if err := f.clientAuthenticated(got[0]); err != nil {
			t.Fatalf("Apple would refuse the revocation's client secret: %v", err)
		}
	}
	_, err := links.FindByProvider(context.Background(), "apple", sub)
	if linkGone && err == nil {
		t.Fatal("the link survived the deletion")
	}
	if !linkGone && err != nil {
		t.Fatalf("the link went: %v", err)
	}
	if me := invoke(t, app, http.MethodGet, "/auth/me", bearer(access), nil, ""); me.StatusCode == http.StatusOK {
		t.Fatal("the deleted account still answers /me")
	}

	// The erasure saga retries its call: the user is gone and nothing is
	// revoked a second time.
	if del := invokeIAM(t, app, http.MethodDelete, path, jsonHeaders(), testMachineCaller, ""); del.StatusCode == http.StatusOK {
		t.Logf("the retry answered 200")
	}
	if n := len(f.revokeRequests()[before:]); n != len(got) {
		t.Fatalf("revoke endpoint called %d times after the retry, want still %d", n, len(got))
	}
}

func TestAppleAdminDeletionRevokesTheGrantOnce(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	stores := newOAuthStores()
	app := newAppleApp(t, f, stores.factory(), nil, appleAdminEnv(true)...)
	driveAppleAdminDeletion(t, app, f, stores.users.LinkedAccounts(), true, true)
}

// Without the knob the admin route is the reference's: the memory store
// deletes one row and leaves the link, and nothing is revoked.
func TestAppleAdminDeletionWithoutTheKnobRevokesNothing(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	stores := newOAuthStores()
	var logs bytes.Buffer
	var mu sync.Mutex
	app := newAppleApp(t, f, stores.factory(), newLogger(&lockedWriter{w: &logs, mu: &mu}, slog.LevelWarn), appleAdminEnv(false)...)
	driveAppleAdminDeletion(t, app, f, stores.users.LinkedAccounts(), false, false)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "admin.deleteUserRevokesProviderGrants") {
		t.Errorf("an apple realm with the console and the knob off started without the warning: %s", logs.String())
	}
}

// On DynamoDB the user's links are swept with the user whatever the knob
// says (DeleteUser, data-model #6): without it the refresh token goes with
// them unrevoked, which is why the knob reads them first.
func TestDynamoDBAppleAdminDeletion(t *testing.T) {
	t.Run("with admin.deleteUserRevokesProviderGrants: revoked once", func(t *testing.T) {
		f := newFakeAppleID(t)
		app, store := newDynamoDBAppleApp(t, f, appleAdminEnv(true)...)
		driveAppleAdminDeletion(t, app, f, store.LinkedAccounts(), true, true)
	})
	t.Run("without it: the link is swept and nothing is revoked", func(t *testing.T) {
		f := newFakeAppleID(t)
		app, store := newDynamoDBAppleApp(t, f, appleAdminEnv(false)...)
		driveAppleAdminDeletion(t, app, f, store.LinkedAccounts(), false, true)
	})
}

// ── configuration ────────────────────────────────────────────────────────────

func TestAppleBlockIsRefusedWhenIncompleteOrMisplaced(t *testing.T) {
	t.Parallel()
	f := newFakeAppleID(t)
	for _, tc := range []struct {
		name  string
		edit  func(apple map[string]any, doc map[string]any)
		env   []string
		wants []string
	}{
		{"no native audiences", func(a, _ map[string]any) { delete(a, "native") }, nil,
			[]string{"oauth.providers.apple.native.audiences", "form_post"}},
		{"no team id, no key id", func(a, _ map[string]any) { delete(a, "teamId"); delete(a, "keyId") }, nil,
			[]string{"teamId", "keyId", "missing"}},
		{"no private key", nil, []string{"AWESOME_AUTH_OAUTH_APPLE_PRIVATE_KEY", ""},
			[]string{"privateKey", "missing"}},
		{"a static client secret", func(a, _ map[string]any) { a["clientSecret"] = map[string]any{"envVar": "APPLE_SECRET"} }, nil,
			[]string{"oauth.providers.apple.clientSecret", "minted"}},
		{"an endpoint override", func(a, _ map[string]any) { a["tokenUrl"] = "https://elsewhere.example.test/token" }, nil,
			[]string{"oauth.providers.apple.tokenUrl", "built-in"}},
		{"a jwks override", func(a, _ map[string]any) {
			a["native"].(map[string]any)["jwksUrl"] = "https://elsewhere.example.test/keys"
		}, nil,
			[]string{"oauth.providers.apple.native.jwksUrl"}},
		{"a key that is not a .p8", nil, []string{"AWESOME_AUTH_OAUTH_APPLE_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----"},
			[]string{"oauth.providers.apple.privateKey", "PKCS #8"}},
		{"teamId on another provider", func(_, doc map[string]any) {
			providerDoc(doc, "acme")["teamId"] = appleTeamID
		}, nil, []string{"oauth.providers.acme.teamId"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := appleDoc()
			apple := providerDoc(doc, "apple")
			if tc.edit != nil {
				tc.edit(apple, doc)
			}
			_, err := New(context.Background(), Options{
				Getenv:         envFunc(appleEnv(t, doc, tc.env...)),
				Logger:         discardLogger(),
				Stores:         newOAuthStores().factory(),
				OAuthEndpoints: f.endpoints,
			})
			if err == nil {
				t.Fatal("started")
			}
			for _, want := range tc.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
			if strings.Contains(err.Error(), "BEGIN") {
				t.Errorf("the error echoes the key: %v", err)
			}
		})
	}
}
