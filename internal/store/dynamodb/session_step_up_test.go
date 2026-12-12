package dynamodb

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awsddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	auth "github.com/nik2208/awesome-go-auth"
)

// The session step-up's store seam (awesome-go-auth v0.20.0,
// auth.SessionAuthenticationStore) and the four session fields it reads and
// writes, against DynamoDB Local. The seam is asserted at run time, not at
// compile time, so that these tests build — and fail — on a store without it.

func stepUpSeam(t *testing.T, store *Store) auth.SessionAuthenticationStore {
	t.Helper()
	seam, ok := any(store).(auth.SessionAuthenticationStore)
	if !ok {
		t.Fatal("the DynamoDB store does not implement auth.SessionAuthenticationStore: POST /2fa/step-up answers 501 on it")
	}
	return seam
}

// TestSessionKeepsItsStepUpFields: Session.MFAAt, TOTPBinding, PhoneBinding
// and StepUpAttempts survive the round trip on every read path and a rotation.
// A session written without them — every row that predates them — reads back
// zero on all four.
func TestSessionKeepsItsStepUpFields(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	ctx := context.Background()
	u := newUser(t, store, "acme")

	mfaAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	sess := sampleSession(u)
	sess.AuthMethods = []string{auth.AMRPassword, auth.AMROTP}
	sess.MFAAt = &mfaAt
	sess.TOTPBinding = "totp-binding-fingerprint"
	sess.PhoneBinding = "phone-binding-fingerprint"
	sess.StepUpAttempts = 2
	if _, err := store.CreateSession(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	check := func(name string, got auth.Session) {
		t.Helper()
		if got.MFAAt == nil || !got.MFAAt.Equal(mfaAt) {
			t.Fatalf("%s: MFAAt = %v, want %v", name, got.MFAAt, mfaAt)
		}
		if got.TOTPBinding != sess.TOTPBinding || got.PhoneBinding != sess.PhoneBinding {
			t.Fatalf("%s: bindings = %q/%q, want %q/%q", name, got.TOTPBinding, got.PhoneBinding, sess.TOTPBinding, sess.PhoneBinding)
		}
		if got.StepUpAttempts != 2 {
			t.Fatalf("%s: StepUpAttempts = %d, want 2", name, got.StepUpAttempts)
		}
	}

	byHash, err := store.GetSessionByRefreshTokenHash(ctx, sess.RefreshTokenHash)
	if err != nil {
		t.Fatal(err)
	}
	check("byHash", byHash)
	byID, err := store.GetSessionByID(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	check("byID", byID)
	listed, err := store.ListSessionsForUser(ctx, u.ID, u.TenantID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list: %v %v", listed, err)
	}
	check("listed", listed[0])
	all, err := store.GetAllSessions(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range all {
		if s.ID == sess.ID {
			check("all", s)
			found = true
		}
	}
	if !found {
		t.Fatal("GetAllSessions did not list the session")
	}

	// A rotation is handed the copy it read with all four zeroed, as a careless
	// caller would hand it; it writes none of them.
	next := byHash
	next.RefreshTokenHash = hashOf(uniqueID("refresh"))
	next.MFAAt, next.TOTPBinding, next.PhoneBinding, next.StepUpAttempts = nil, "", "", 0
	if err := rotateOnce(t, store, sess.RefreshTokenHash, next); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	rotated, err := store.GetSessionByRefreshTokenHash(ctx, next.RefreshTokenHash)
	if err != nil {
		t.Fatal(err)
	}
	check("after rotation", rotated)

	legacy := sampleSession(u)
	if _, err := store.CreateSession(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	raw := rawItem(t, client, store.table, sessionPK(legacy.ID), skSession)
	for _, name := range []string{"mfaAt", "totpBinding", "phoneBinding", "stepUpAttempts"} {
		if _, present := raw[name]; present {
			t.Fatalf("a session without %s wrote the attribute: %v", name, raw[name])
		}
	}
	got, err := store.GetSessionByID(ctx, legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MFAAt != nil || got.TOTPBinding != "" || got.PhoneBinding != "" || got.StepUpAttempts != 0 {
		t.Fatalf("a row without the step-up attributes reads back %+v, want them zero", got)
	}
}

// TestRecordSecondFactorWritesOnlyItsOwnFields: amr, mfaAt and the attempt
// count change, and nothing a refresh or a revocation owns does.
func TestRecordSecondFactorWritesOnlyItsOwnFields(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	seam := stepUpSeam(t, store)
	ctx := context.Background()
	u := newUser(t, store, "acme")

	sess := sampleSession(u)
	sess.AuthMethods = []string{auth.AMRPassword}
	sess.TOTPBinding = "bound"
	if _, err := store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if _, err := seam.RecordStepUpAttempt(ctx, sess.ID, auth.StepUpFailureLimit, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := rawItem(t, client, store.table, sessionPK(sess.ID), skSession)

	at := time.Now().UTC().Truncate(time.Microsecond)
	got, err := seam.RecordSecondFactor(ctx, sess.ID, []string{auth.AMRPassword, auth.AMROTP}, at)
	if err != nil {
		t.Fatalf("RecordSecondFactor: %v", err)
	}
	if !slices.Equal(got.AuthMethods, []string{"pwd", "otp"}) || got.MFAAt == nil || !got.MFAAt.Equal(at) || got.StepUpAttempts != 0 {
		t.Fatalf("returned %+v, want amr [pwd otp], MFAAt %v, no attempts", got, at)
	}
	if got.ID != sess.ID || got.RefreshTokenHash != sess.RefreshTokenHash || got.TOTPBinding != "bound" {
		t.Fatalf("returned session lost its row: %+v", got)
	}
	after := rawItem(t, client, store.table, sessionPK(sess.ID), skSession)
	for _, name := range []string{attrRefreshHash, attrGen, attrExpiresAt, attrEpoch, attrCreatedAt, "totpBinding", attrTTL} {
		if fmt.Sprint(before[name]) != fmt.Sprint(after[name]) {
			t.Fatalf("RecordSecondFactor changed %s: %v -> %v", name, before[name], after[name])
		}
	}
	if _, present := after[attrRevokedAt]; present {
		t.Fatal("RecordSecondFactor wrote a revocation")
	}

	if _, err := seam.RecordSecondFactor(ctx, uniqueID("ses"), []string{"pwd"}, at); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("missing session: %v, want ErrSessionNotFound", err)
	}
	if _, err := seam.RecordSecondFactor(ctx, "not a/valid#id", []string{"pwd"}, at); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("malformed id: %v, want ErrSessionNotFound", err)
	}
}

// TestStepUpSeamRefusesARevokedSession: a session revoked by logout, by an
// administrator or by the account's session epoch is ErrSessionRevoked on
// both methods, and the revoked row is left as it was.
func TestStepUpSeamRefusesARevokedSession(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	seam := stepUpSeam(t, store)
	ctx := context.Background()

	revokers := map[string]func(u auth.User, sess auth.Session){
		"logout": func(_ auth.User, sess auth.Session) {
			at := time.Now().UTC()
			sess.RevokedAt = &at
			if err := store.UpdateSession(ctx, sess); err != nil {
				t.Fatal(err)
			}
		},
		"admin": func(_ auth.User, sess auth.Session) {
			if err := store.RevokeSessionByID(ctx, sess.ID); err != nil {
				t.Fatal(err)
			}
		},
		"epoch": func(u auth.User, _ auth.Session) {
			if err := store.RevokeSessionsForUser(ctx, u.ID, u.TenantID); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, revoke := range revokers {
		u := newUser(t, store, "acme")
		sess := sampleSession(u)
		sess.AuthMethods = []string{auth.AMRPassword}
		if _, err := store.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
		revoke(u, sess)
		if _, err := seam.RecordSecondFactor(ctx, sess.ID, []string{"pwd", "otp"}, time.Now()); !errors.Is(err, auth.ErrSessionRevoked) {
			t.Errorf("%s: RecordSecondFactor = %v, want ErrSessionRevoked", name, err)
		}
		if _, err := seam.RecordStepUpAttempt(ctx, sess.ID, auth.StepUpFailureLimit, time.Now()); !errors.Is(err, auth.ErrSessionRevoked) {
			t.Errorf("%s: RecordStepUpAttempt = %v, want ErrSessionRevoked", name, err)
		}
		got, err := store.GetSessionByID(ctx, sess.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.RevokedAt == nil {
			t.Errorf("%s: the session reads back live", name)
		}
		if name != "epoch" {
			// Revoked by id: the condition refused both writes outright.
			raw := rawItem(t, client, store.table, sessionPK(sess.ID), skSession)
			if _, present := raw["mfaAt"]; present {
				t.Errorf("%s: a revoked session gained mfaAt", name)
			}
			if _, present := raw["stepUpAttempts"]; present {
				t.Errorf("%s: a revoked session's attempt was counted", name)
			}
		}
	}
}

// TestRecordStepUpAttemptSpendsTheBudget: each attempt is counted; the one
// past the limit revokes the session in the same call, at the time given and
// with its own reason; after that every attempt is ErrSessionRevoked. An
// accepted code (RecordSecondFactor) resets the count.
func TestRecordStepUpAttemptSpendsTheBudget(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	seam := stepUpSeam(t, store)
	ctx := context.Background()
	u := newUser(t, store, "acme")
	sess := sampleSession(u)
	if _, err := store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	const limit = 3

	for i := 1; i <= 2; i++ {
		got, err := seam.RecordStepUpAttempt(ctx, sess.ID, limit, time.Now())
		if err != nil || got.StepUpAttempts != i || got.RevokedAt != nil {
			t.Fatalf("attempt %d: %+v, %v", i, got, err)
		}
	}
	if _, err := seam.RecordSecondFactor(ctx, sess.ID, []string{"pwd", "otp"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= limit; i++ {
		got, err := seam.RecordStepUpAttempt(ctx, sess.ID, limit, time.Now())
		if err != nil || got.StepUpAttempts != i || got.RevokedAt != nil {
			t.Fatalf("after the reset, attempt %d: %+v, %v", i, got, err)
		}
	}
	at := time.Now().UTC().Add(time.Second).Truncate(time.Microsecond)
	over, err := seam.RecordStepUpAttempt(ctx, sess.ID, limit, at)
	if err != nil {
		t.Fatalf("the attempt past the limit: %v", err)
	}
	if over.RevokedAt == nil || !over.RevokedAt.Equal(at) || over.StepUpAttempts != limit+1 {
		t.Fatalf("the attempt past the limit returned %+v, want it revoked at %v with %d attempts", over, at, limit+1)
	}
	raw := rawItem(t, client, store.table, sessionPK(sess.ID), skSession)
	if got := getS(raw, attrRevokedReason); got != "step_up_budget" {
		t.Fatalf("revokedReason = %q, want %q", got, "step_up_budget")
	}
	if _, err := seam.RecordStepUpAttempt(ctx, sess.ID, limit, time.Now()); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("an attempt on the revoked session: %v, want ErrSessionRevoked", err)
	}
	if got, err := store.GetSessionByRefreshTokenHash(ctx, sess.RefreshTokenHash); err != nil || got.RevokedAt == nil {
		t.Fatalf("the refresh after the budget ran out: %+v, %v; want the session revoked", got, err)
	}
	if _, err := seam.RecordStepUpAttempt(ctx, uniqueID("ses"), limit, time.Now()); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("missing session: %v, want ErrSessionNotFound", err)
	}
}

// TestConcurrentStepUpAttemptsHonourTheBudget: guesses that arrive together
// each get a count of their own, so exactly limit of them come back live —
// with the counts 1..limit — and every other one is refused or revokes.
func TestConcurrentStepUpAttemptsHonourTheBudget(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	seam := stepUpSeam(t, store)
	ctx := context.Background()
	u := newUser(t, store, "acme")
	sess := sampleSession(u)
	if _, err := store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	const limit, racers = 3, 8
	var live [racers + 1]atomic.Int32
	results := runRace(racers, func() error {
		got, err := seam.RecordStepUpAttempt(ctx, sess.ID, limit, time.Now())
		switch {
		case err != nil:
			return err
		case got.RevokedAt != nil:
			return auth.ErrSessionRevoked
		}
		live[got.StepUpAttempts].Add(1)
		return nil
	})
	winners, losers, unexpected := tally(results, auth.ErrSessionRevoked)
	if len(unexpected) != 0 || winners != limit || losers != racers-limit {
		t.Fatalf("%d live, %d refused, unexpected %v; want %d live and %d refused", winners, losers, unexpected, limit, racers-limit)
	}
	for count := 1; count <= limit; count++ {
		if live[count].Load() != 1 {
			t.Fatalf("count %d was handed to %d attempts, want exactly one", count, live[count].Load())
		}
	}
	got, err := store.GetSessionByID(ctx, sess.ID)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("after the race: %+v, %v; want the session revoked", got, err)
	}
}

// ── through the core ─────────────────────────────────────────────────────────

// stepUpCore is the core over a hooked store: the session step-up, a refresh
// and a logout all run against the same DynamoDB table, and a test can run one
// between two of another's requests.
type stepUpCore struct {
	svc    *auth.Service
	store  *Store
	hooked *hookedAPI
	client *awsddb.Client
}

func newStepUpCore(t *testing.T, extra ...auth.Option) stepUpCore {
	t.Helper()
	store, hooked, client := newHookedStore(t)
	core, err := auth.New(append([]auth.Option{
		auth.WithSecret("a-test-signing-secret-of-at-least-32-bytes"),
		auth.WithUserStore(store),
		auth.WithSessionStore(store),
		auth.WithRevokeSessionsOnPasswordReset(true),
	}, extra...)...)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return stepUpCore{svc: core.Service(), store: store, hooked: hooked, client: client}
}

// totpSession registers an account, enrols TOTP and completes the
// password-and-TOTP challenge: a session bound to the authenticator, amr
// [pwd otp].
func (c stepUpCore) totpSession(t *testing.T) (secret string, tokens auth.AuthTokens) {
	t.Helper()
	ctx := context.Background()
	email := uniqueEmail("stepup")
	user, _, err := c.svc.Register(ctx, auth.RegisterInput{Email: email, Password: "correct-horse-battery-1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if secret, err = c.svc.SetupTOTP(ctx, user.ID, user.TenantID); err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	if err := c.svc.VerifyTOTPSetup(ctx, user.ID, user.TenantID, secret, totpNow(t, secret)); err != nil {
		t.Fatalf("VerifyTOTPSetup: %v", err)
	}
	login, err := c.svc.LoginWithChallenge(ctx, auth.LoginInput{Email: email, Password: "correct-horse-battery-1"})
	if err != nil || login.Challenge == nil {
		t.Fatalf("LoginWithChallenge = %+v, %v; want the TOTP challenge", login, err)
	}
	subject, err := c.svc.VerifyTempToken(login.Challenge.TempToken)
	if err != nil {
		t.Fatalf("VerifyTempToken: %v", err)
	}
	if _, tokens, err = c.svc.CompleteTOTPChallenge(ctx, subject, totpNow(t, secret)); err != nil {
		t.Fatalf("CompleteTOTPChallenge: %v", err)
	}
	return secret, tokens
}

// once runs f the first time the store issues an UpdateItem whose expression
// names attribute, before that request is sent.
func (c stepUpCore) once(attribute string, f func()) {
	var fired atomic.Bool
	c.hooked.setBefore(func(op string, in any) error {
		u, ok := in.(*awsddb.UpdateItemInput)
		if op != "UpdateItem" || !ok || u.UpdateExpression == nil ||
			!strings.Contains(*u.UpdateExpression, "#"+attribute) || !fired.CompareAndSwap(false, true) {
			return nil
		}
		c.hooked.setBefore(nil)
		f()
		return nil
	})
}

// onceBeforeRotation runs f the first time the store sends a transaction —
// the rotation a refresh writes back after its read.
func (c stepUpCore) onceBeforeRotation(f func()) {
	var fired atomic.Bool
	c.hooked.setBefore(func(op string, _ any) error {
		if op != "TransactWriteItems" || !fired.CompareAndSwap(false, true) {
			return nil
		}
		c.hooked.setBefore(nil)
		f()
		return nil
	})
}

// TestStepUpNeverUndoesAConcurrentWrite: the races the seam exists for, each
// driven through the core over DynamoDB Local, with the interleaved call run
// between the step-up's checks and its write of the factor.
func TestStepUpNeverUndoesAConcurrentWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a refresh between the read and the write stays rotated", func(t *testing.T) {
		t.Parallel()
		c := newStepUpCore(t)
		secret, tokens := c.totpSession(t)
		sid := sessionIDOfToken(t, tokens.AccessToken)
		var rotated auth.AuthTokens
		c.once("mfaAt", func() {
			var err error
			if rotated, err = c.svc.Refresh(ctx, tokens.RefreshToken); err != nil {
				t.Errorf("the interleaved refresh: %v", err)
			}
		})
		stepped, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, totpNow(t, secret))
		if err != nil {
			t.Fatalf("StepUp: %v", err)
		}
		if stepped.RefreshToken != "" {
			t.Fatal("the step-up minted a refresh token")
		}
		raw := rawItem(t, c.client, c.store.table, sessionPK(sid), skSession)
		if got := getS(raw, attrRefreshHash); got != hashOf(rotated.RefreshToken) {
			t.Fatalf("refreshHash after the step-up = %q, want the rotated token's %q", got, hashOf(rotated.RefreshToken))
		}
		if got := getN(raw, attrGen); got != 2 {
			t.Fatalf("gen after the step-up = %d, want 2", got)
		}
		stepMFA, ok := tokenClaimUnix(t, stepped.AccessToken, auth.ClaimMFAAt)
		if !ok {
			t.Fatal("the stepped-up token carries no mfa_at")
		}
		// The rotated token refreshes and carries the step-up's mfa_at; the
		// token it replaced is still a replay.
		next, err := c.svc.Refresh(ctx, rotated.RefreshToken)
		if err != nil {
			t.Fatalf("the rotated refresh token after the step-up: %v", err)
		}
		if got, _ := tokenClaimUnix(t, next.AccessToken, auth.ClaimMFAAt); got != stepMFA {
			t.Fatalf("mfa_at after the refresh = %d, want the step-up's %d", got, stepMFA)
		}
		if _, err := c.svc.Refresh(ctx, tokens.RefreshToken); err == nil {
			t.Fatal("the rotated-out refresh token works again after the step-up")
		}
	})

	revocations := map[string]func(c stepUpCore, tokens auth.AuthTokens){
		"logout": func(c stepUpCore, tokens auth.AuthTokens) {
			if err := c.svc.Logout(ctx, tokens.RefreshToken); err != nil {
				t.Errorf("the interleaved logout: %v", err)
			}
		},
		"admin revocation": func(c stepUpCore, tokens auth.AuthTokens) {
			if err := c.store.RevokeSessionByID(ctx, sessionIDOfToken(t, tokens.AccessToken)); err != nil {
				t.Errorf("the interleaved revocation: %v", err)
			}
		},
		"password reset": func(c stepUpCore, tokens auth.AuthTokens) {
			user, err := c.svc.VerifyAccess(ctx, tokens.AccessToken)
			if err != nil {
				t.Errorf("read the user: %v", err)
				return
			}
			if err := c.store.RevokeSessionsForUser(ctx, user.ID, user.TenantID); err != nil {
				t.Errorf("the interleaved reset revocation: %v", err)
			}
		},
	}
	for name, revoke := range revocations {
		t.Run("a "+name+" between the read and the write stays revoked", func(t *testing.T) {
			t.Parallel()
			c := newStepUpCore(t)
			secret, tokens := c.totpSession(t)
			sid := sessionIDOfToken(t, tokens.AccessToken)
			before := rawItem(t, c.client, c.store.table, sessionPK(sid), skSession)
			c.once("mfaAt", func() { revoke(c, tokens) })
			if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, totpNow(t, secret)); !errors.Is(err, auth.ErrSessionRevoked) {
				t.Fatalf("StepUp = %v, want ErrSessionRevoked", err)
			}
			got, err := c.store.GetSessionByID(ctx, sid)
			if err != nil || got.RevokedAt == nil {
				t.Fatalf("after the step-up: %+v, %v; the step-up resurrected the session", got, err)
			}
			if _, err := c.svc.Refresh(ctx, tokens.RefreshToken); err == nil {
				t.Fatal("the revoked session refreshes after the step-up")
			}
			after := rawItem(t, c.client, c.store.table, sessionPK(sid), skSession)
			if getS(after, attrRefreshHash) != getS(before, attrRefreshHash) {
				t.Fatal("the step-up moved the refresh hash")
			}
		})
	}

	t.Run("a step-up between the read and the write-back of a refresh is kept", func(t *testing.T) {
		t.Parallel()
		c := newStepUpCore(t)
		secret, tokens := c.totpSession(t)
		sid := sessionIDOfToken(t, tokens.AccessToken)
		login, err := c.store.GetSessionByID(ctx, sid)
		if err != nil || login.MFAAt == nil {
			t.Fatalf("the login recorded no mfaAt: %+v, %v", login, err)
		}
		// One wrong code first, so the reset of the count is visible too.
		if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, wrongTOTP(t, secret)); !errors.Is(err, auth.ErrInvalidCode) {
			t.Fatalf("a wrong code: %v, want ErrInvalidCode", err)
		}
		var stepped auth.Session
		c.onceBeforeRotation(func() {
			if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, totpNow(t, secret)); err != nil {
				t.Errorf("the interleaved step-up: %v", err)
			}
			stepped, _ = c.store.GetSessionByID(ctx, sid)
		})
		rotated, err := c.svc.Refresh(ctx, tokens.RefreshToken)
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if stepped.MFAAt == nil || !stepped.MFAAt.After(*login.MFAAt) {
			t.Fatalf("the step-up did not move mfaAt: %v -> %v", login.MFAAt, stepped.MFAAt)
		}
		got, err := c.store.GetSessionByID(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		if got.MFAAt == nil || !got.MFAAt.Equal(*stepped.MFAAt) {
			t.Fatalf("the refresh's write-back undid the step-up: mfaAt %v, want %v", got.MFAAt, stepped.MFAAt)
		}
		if got.StepUpAttempts != 0 {
			t.Fatalf("the refresh's write-back put the attempt count back to %d", got.StepUpAttempts)
		}
		if !slices.Equal(got.AuthMethods, []string{"pwd", "otp"}) {
			t.Fatalf("amr after the refresh = %v", got.AuthMethods)
		}
		if mfa, _ := tokenClaimUnix(t, rotated.AccessToken, auth.ClaimMFAAt); mfa != stepped.MFAAt.Unix() {
			t.Fatalf("the refreshed token's mfa_at = %d, want the step-up's %d", mfa, stepped.MFAAt.Unix())
		}
	})
}

// TestStepUpBudgetThroughTheCore: the wrong code that reaches the core's
// StepUpFailureLimit revokes the session on DynamoDB, and its refresh token
// dies with it.
func TestStepUpBudgetThroughTheCore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	c := newStepUpCore(t)
	secret, tokens := c.totpSession(t)
	wrong := wrongTOTP(t, secret)
	for i := 1; i < auth.StepUpFailureLimit; i++ {
		if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, wrong); !errors.Is(err, auth.ErrInvalidCode) {
			t.Fatalf("wrong code %d: %v, want ErrInvalidCode", i, err)
		}
	}
	if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, wrong); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("wrong code %d: %v, want ErrSessionRevoked", auth.StepUpFailureLimit, err)
	}
	if _, err := c.svc.StepUp(ctx, tokens.AccessToken, auth.TwoFactorMethodTOTP, totpNow(t, secret)); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("a right code after the budget: %v, want ErrSessionRevoked", err)
	}
	if _, err := c.svc.Refresh(ctx, tokens.RefreshToken); !errors.Is(err, auth.ErrSessionRevoked) {
		t.Fatalf("Refresh after the budget: %v, want ErrSessionRevoked", err)
	}
}

// TestSMSStepUpThroughTheCore: the SMS half of the step-up on DynamoDB. The
// code SendStepUpSMS texts is stored in the account's SMS-code slot under a
// hash scoped to the session; a wrong code is counted and burns nothing, the
// right one is spent, moves mfa_at and adds "sms" to amr. A session whose
// phone changed since it opened is refused before any SMS is sent.
func TestSMSStepUpThroughTheCore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var (
		mu   sync.Mutex
		sent []auth.SMSCodeDelivery
	)
	c := newStepUpCore(t, auth.WithSMSCodeSender(func(_ context.Context, d auth.SMSCodeDelivery) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, d)
		return nil
	}))
	lastCode := func() (string, int) {
		mu.Lock()
		defer mu.Unlock()
		if len(sent) == 0 {
			return "", 0
		}
		return sent[len(sent)-1].Code, len(sent)
	}

	email := uniqueEmail("smsstepup")
	user, _, err := c.svc.Register(ctx, auth.RegisterInput{Email: email, Password: "correct-horse-battery-1"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := c.svc.UpdatePhoneNumber(ctx, auth.AddPhoneInput{UserID: user.ID, TenantID: user.TenantID, PhoneNumber: "+390612345678"}); err != nil {
		t.Fatalf("UpdatePhoneNumber: %v", err)
	}
	login, err := c.svc.LoginWithChallenge(ctx, auth.LoginInput{Email: email, Password: "correct-horse-battery-1"})
	if err != nil || login.Challenge != nil {
		t.Fatalf("LoginWithChallenge = %+v, %v; want a password session", login, err)
	}
	access := login.Tokens.AccessToken
	sid := sessionIDOfToken(t, access)
	if _, ok := tokenClaimUnix(t, access, auth.ClaimMFAAt); ok {
		t.Fatal("a password-only session carries mfa_at")
	}

	methods, err := c.svc.StepUpMethods(ctx, access)
	if err != nil || !slices.Equal(methods, []string{auth.TwoFactorMethodSMS}) {
		t.Fatalf("StepUpMethods = %v, %v; want [sms]", methods, err)
	}
	if err := c.svc.SendStepUpSMS(ctx, access); err != nil {
		t.Fatalf("SendStepUpSMS: %v", err)
	}
	code, n := lastCode()
	if n != 1 || code == "" {
		t.Fatalf("SendStepUpSMS sent %d messages", n)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, err := c.svc.StepUp(ctx, access, auth.TwoFactorMethodSMS, wrong); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("a wrong SMS code: %v, want ErrInvalidCode", err)
	}
	if got, _ := c.store.GetSessionByID(ctx, sid); got.StepUpAttempts != 1 {
		t.Fatalf("the wrong code was counted %d times, want once", got.StepUpAttempts)
	}
	stepped, err := c.svc.StepUp(ctx, access, auth.TwoFactorMethodSMS, code)
	if err != nil {
		t.Fatalf("StepUp with the texted code: %v", err)
	}
	if _, ok := tokenClaimUnix(t, stepped.AccessToken, auth.ClaimMFAAt); !ok {
		t.Fatal("the stepped-up token carries no mfa_at")
	}
	got, err := c.store.GetSessionByID(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.AuthMethods, []string{auth.AMRPassword, auth.AMRSMS}) || got.MFAAt == nil || got.StepUpAttempts != 0 {
		t.Fatalf("after the SMS step-up the session is %+v, want amr [pwd sms], mfaAt set, no attempts", got)
	}
	if _, err := c.svc.StepUp(ctx, access, auth.TwoFactorMethodSMS, code); !errors.Is(err, auth.ErrInvalidCode) {
		t.Fatalf("the spent code again: %v, want ErrInvalidCode", err)
	}

	// The phone moves: the session is bound to the old number, so no SMS
	// goes out and the methods list is empty.
	if _, err := c.svc.UpdatePhoneNumber(ctx, auth.AddPhoneInput{UserID: user.ID, TenantID: user.TenantID, PhoneNumber: "+390699999999"}); err != nil {
		t.Fatalf("UpdatePhoneNumber: %v", err)
	}
	if err := c.svc.SendStepUpSMS(ctx, access); !errors.Is(err, auth.ErrReauthenticationRequired) {
		t.Fatalf("SendStepUpSMS after the phone changed: %v, want ErrReauthenticationRequired", err)
	}
	if _, n := lastCode(); n != 1 {
		t.Fatalf("%d SMS sent, want the first alone", n)
	}
}

// ── helpers ──────────────────────────────────────────────────────────────────

func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func tokenClaimUnix(t *testing.T, token, name string) (int64, bool) {
	t.Helper()
	v, ok := tokenClaims(t, token)[name].(float64)
	return int64(v), ok
}

func sessionIDOfToken(t *testing.T, token string) string {
	t.Helper()
	sid, _ := tokenClaims(t, token)["sid"].(string)
	if sid == "" {
		t.Fatal("access token carries no sid")
	}
	return sid
}

// totpAt is RFC 6238 with the core's parameters (HMAC-SHA1, six digits, a
// 30-second step) for the step counter.
func totpAt(t *testing.T, secret string, counter uint64) string {
	t.Helper()
	s := strings.ToUpper(strings.TrimSpace(secret))
	if pad := len(s) % 8; pad != 0 {
		s += strings.Repeat("=", 8-pad)
	}
	key, err := base32.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("TOTP secret %q is not base32: %v", secret, err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// totpNow is the code for the current step, waiting out a step about to roll
// over so a slow call cannot turn a good code into a stale one.
func totpNow(t *testing.T, secret string) string {
	t.Helper()
	const step = 30 * time.Second
	if left := step - time.Duration(time.Now().UnixNano())%step; left < 3*time.Second {
		time.Sleep(left + 200*time.Millisecond)
	}
	return totpAt(t, secret, uint64(time.Now().Unix())/30)
}

// wrongTOTP is a code none of the steps the core's window accepts produces.
func wrongTOTP(t *testing.T, secret string) string {
	t.Helper()
	now := uint64(time.Now().Unix()) / 30
	valid := map[string]bool{}
	for c := now - 2; c <= now+2; c++ {
		valid[totpAt(t, secret, c)] = true
	}
	for _, code := range []string{"000000", "111111", "222222", "333333", "444444"} {
		if !valid[code] {
			return code
		}
	}
	t.Fatal("no wrong code found")
	return ""
}
