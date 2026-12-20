package dynamodb

import (
	"context"
	"errors"
	"testing"

	awsddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	auth "github.com/nik2208/awesome-go-auth"
)

// auth.OtherSessionsRevoker: the account's epoch is raised and the kept
// session's stamp with it, in one transaction.

func openSession(t *testing.T, store *Store, u auth.User) auth.Session {
	t.Helper()
	sess := sampleSession(u)
	if _, err := store.CreateSession(context.Background(), sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	return sess
}

func TestRevokeOtherSessionsKeepsOne(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	ctx := context.Background()
	u, other := newUser(t, store, "acme"), newUser(t, store, "acme")
	kept, gone, theirs := openSession(t, store, u), openSession(t, store, u), openSession(t, store, other)

	// Twice: from an account never revoked, and from one that has an epoch.
	for round := int64(1); round <= 2; round++ {
		if err := store.RevokeOtherSessionsForUser(ctx, u.ID, u.TenantID, kept.ID); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		revokedEverywhere(t, store, kept, false)
		revokedEverywhere(t, store, gone, true)
		revokedEverywhere(t, store, theirs, false)
		m := rawItem(t, client, store.table, userPK(u.TenantID, u.ID), skSessionEpoch)
		if getN(m, attrEpoch) != round || getS(m, attrRevokedReason) != reasonPasswordChange || getS(m, attrType) != typeSessionEpoch {
			t.Errorf("round %d: epoch item = %v", round, m)
		}
		gone = openSession(t, store, u)
		revokedEverywhere(t, store, gone, false)
	}

	// The kept session is an ordinary one: it refreshes, and a reset ends it.
	next := kept
	next.RefreshTokenHash = hashOf(uniqueID("refresh"))
	if err := store.UpdateSession(WithRotationScope(ctx), next); err != nil {
		t.Errorf("the kept session does not refresh: %v", err)
	}
	if err := store.RevokeSessionsForUser(ctx, u.ID, u.TenantID); err != nil {
		t.Fatal(err)
	}
	revokedEverywhere(t, store, next, true)
}

// A session that was written before the stamp existed can be kept too.
func TestRevokeOtherSessionsKeepsAnUnstampedSession(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	u := newUser(t, store, "acme")
	kept := openSession(t, store, u)
	remove := "REMOVE #epoch"
	if _, err := client.UpdateItem(context.Background(), &awsddb.UpdateItemInput{
		TableName: &store.table, Key: key(sessionPK(kept.ID), skSession),
		UpdateExpression: &remove, ExpressionAttributeNames: exprNames(attrEpoch),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeOtherSessionsForUser(context.Background(), u.ID, u.TenantID, kept.ID); err != nil {
		t.Fatal(err)
	}
	revokedEverywhere(t, store, kept, false)
}

// What cannot be kept is not: no id, an unknown one, another account's, one
// revoked by its id, one an earlier raise ended. Nothing comes back to life, no
// item appears for an unknown id, and every session of the account ends.
func TestRevokeOtherSessionsNeverRevives(t *testing.T) {
	t.Parallel()
	store, client := newStore(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		keep func(t *testing.T, u auth.User) string
	}{
		{"no id", func(*testing.T, auth.User) string { return "" }},
		{"unknown", func(*testing.T, auth.User) string { return "ses_unknown" }},
		{"another account's", func(t *testing.T, _ auth.User) string { return openSession(t, store, newUser(t, store, "acme")).ID }},
		{"revoked by id", func(t *testing.T, u auth.User) string {
			id := openSession(t, store, u).ID
			if err := store.RevokeSessionByID(ctx, id); err != nil {
				t.Fatal(err)
			}
			return id
		}},
		{"ended by a reset", func(t *testing.T, u auth.User) string {
			id := openSession(t, store, u).ID
			if err := store.RevokeSessionsForUser(ctx, u.ID, u.TenantID); err != nil {
				t.Fatal(err)
			}
			return id
		}},
	} {
		u := newUser(t, store, "acme")
		keep := tc.keep(t, u)
		live := openSession(t, store, u)
		if err := store.RevokeOtherSessionsForUser(ctx, u.ID, u.TenantID, keep); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		revokedEverywhere(t, store, live, true)
		if keep == "" {
			continue
		}
		got, err := store.GetSessionByID(ctx, keep)
		switch {
		case tc.name == "unknown":
			if !errors.Is(err, auth.ErrSessionNotFound) {
				t.Errorf("unknown: the call created a session item: %+v, %v", got, err)
			}
		case tc.name == "another account's":
			if err != nil || got.RevokedAt != nil {
				t.Errorf("another account's session = %+v, %v; want untouched", got, err)
			}
		case err != nil || got.RevokedAt == nil:
			t.Errorf("%s: the session reads %+v, %v; want it still revoked", tc.name, got, err)
		}
	}
	_ = client
}

// A reset that lands between the read and the transaction wins: the session it
// ended is not kept.
func TestRevokeOtherSessionsLosesToAConcurrentReset(t *testing.T) {
	t.Parallel()
	store, hooked, _ := newHookedStore(t)
	ctx := context.Background()
	u := newUser(t, store, "acme")
	kept := openSession(t, store, u)
	raced := false
	hooked.setBefore(func(op string, _ any) error {
		if op == "TransactWriteItems" && !raced {
			raced = true
			return store.RevokeSessionsForUser(ctx, u.ID, u.TenantID)
		}
		return nil
	})
	if err := store.RevokeOtherSessionsForUser(ctx, u.ID, u.TenantID, kept.ID); err != nil {
		t.Fatal(err)
	}
	hooked.setBefore(nil)
	if !raced {
		t.Fatal("the race did not happen")
	}
	revokedEverywhere(t, store, kept, true)
}

// A refresh of the kept session that read it before the change and rotates it
// after is answered, and one of an ended session is refused, as before.
func TestARefreshOfTheKeptSessionSurvivesTheChange(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	u := newUser(t, store, "acme")
	for _, scoped := range []bool{true, false} {
		kept, gone := openSession(t, store, u), openSession(t, store, u)
		ctx := context.Background()
		if scoped {
			ctx = WithRotationScope(ctx)
		}
		for _, sess := range []auth.Session{kept, gone} {
			if _, err := store.GetSessionByRefreshTokenHash(ctx, sess.RefreshTokenHash); err != nil {
				t.Fatalf("read: %v", err)
			}
		}
		if err := store.RevokeOtherSessionsForUser(context.Background(), u.ID, u.TenantID, kept.ID); err != nil {
			t.Fatal(err)
		}
		kept.RefreshTokenHash, gone.RefreshTokenHash = hashOf(uniqueID("refresh")), hashOf(uniqueID("refresh"))
		if err := store.UpdateSession(ctx, kept); err != nil {
			t.Errorf("scoped=%v: the kept session's refresh = %v, want it to stand", scoped, err)
		}
		if err := store.UpdateSession(ctx, gone); !errors.Is(err, auth.ErrSessionRevoked) {
			t.Errorf("scoped=%v: the ended session's refresh = %v, want ErrSessionRevoked", scoped, err)
		}
	}
}

func TestRevokeOtherSessionsValidatesItsKeys(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	if err := store.RevokeOtherSessionsForUser(context.Background(), "", "acme", "x"); err == nil {
		t.Error("an empty user id was accepted")
	}
}

// The core's reset and refresh over this store, with the events on: the reset
// ends the sessions by the epoch, which names none, and the event still names
// them; a refresh token presented again after its rotation, which this store
// answers as unknown once it has ended the session, is announced too.
func TestTheCoreAnnouncesWhatThisStoreEnds(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()
	bus := auth.NewEventBus()
	var got []auth.Event
	bus.Subscribe(auth.EventSessionRevoked, func(ev auth.Event) { got = append(got, ev) })
	core, err := auth.New(
		auth.WithSecret("a-test-signing-secret-of-at-least-32-bytes"),
		auth.WithUserStore(store), auth.WithSessionStore(store), auth.WithEventBus(bus),
		auth.WithRevokeSessionsOnPasswordReset(true), auth.WithSessionRevokedEvents(true),
	)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	svc := core.Service()
	email := uniqueEmail("announce")
	user, _, err := svc.Register(ctx, auth.RegisterInput{Email: email, Password: "correct-horse-battery-1"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	var tokens auth.AuthTokens
	for range 3 {
		if _, tokens, err = svc.Login(ctx, auth.LoginInput{Email: email, Password: "correct-horse-battery-1"}); err != nil {
			t.Fatal(err)
		}
		want[core.SessionIDOfAccessToken(tokens.AccessToken)] = true
	}

	if _, err := svc.Refresh(WithRotationScope(ctx), tokens.RefreshToken); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, err := svc.Refresh(WithRotationScope(ctx), tokens.RefreshToken); err == nil {
		t.Fatal("a rotated-out token refreshed")
	}
	replayed := core.SessionIDOfAccessToken(tokens.AccessToken)
	if len(got) != 1 || got[0].SessionID != replayed || got[0].UserID != user.ID || got[0].Data["reason"] != auth.SessionRevokedByRefreshReplay {
		t.Fatalf("after the replay: %+v, want session %s", got, replayed)
	}
	got = nil

	token, err := svc.ForgotPassword(ctx, auth.ForgotPasswordInput{Email: email})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ResetPassword(ctx, auth.ResetPasswordInput{Token: token, NewPassword: "correct-horse-battery-2"}); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if len(got) != 1 || got[0].Data["reason"] != auth.SessionRevokedByPasswordReset || got[0].UserID != user.ID {
		t.Fatalf("after the reset: %+v, want one event", got)
	}
	ids, _ := got[0].Data["sessionIds"].([]string)
	if len(ids) != len(want) {
		t.Errorf("announced %v, want the %d sessions", ids, len(want))
	}
	for _, id := range ids {
		if !want[id] {
			t.Errorf("announced %s, which is not a session of the account", id)
		}
	}
}
