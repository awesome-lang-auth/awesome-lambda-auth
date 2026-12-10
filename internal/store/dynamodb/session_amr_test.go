package dynamodb

import (
	"context"
	"slices"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// TestSessionKeepsItsAuthMethods: Session.AuthMethods (the amr of every access
// token the session mints, awesome-go-auth U8) survives the round trip, every
// read path and a rotation, in order. A session written without it reads back
// with none, which the core answers by putting no amr on the token.
func TestSessionKeepsItsAuthMethods(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()
	u := newUser(t, store, "acme")

	sess := sampleSession(u)
	sess.AuthMethods = []string{auth.AMRPassword, auth.AMROTP}
	if _, err := store.CreateSession(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	want := []string{"pwd", "otp"}

	byHash, err := store.GetSessionByRefreshTokenHash(ctx, sess.RefreshTokenHash)
	if err != nil {
		t.Fatal(err)
	}
	byID, err := store.GetSessionByID(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := store.ListSessionsForUser(ctx, u.ID, u.TenantID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list: %v %v", listed, err)
	}
	for name, got := range map[string]auth.Session{"byHash": byHash, "byID": byID, "listed": listed[0]} {
		if !slices.Equal(got.AuthMethods, want) {
			t.Fatalf("%s: AuthMethods = %v, want %v", name, got.AuthMethods, want)
		}
	}

	next := byHash
	next.RefreshTokenHash = hashOf(uniqueID("refresh"))
	next.ExpiresAt = sess.ExpiresAt.Add(time.Hour)
	next.AuthMethods = nil // a rotation never rewrites the methods
	if err := rotateOnce(t, store, sess.RefreshTokenHash, next); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	rotated, err := store.GetSessionByRefreshTokenHash(ctx, next.RefreshTokenHash)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rotated.AuthMethods, want) {
		t.Fatalf("after rotation AuthMethods = %v, want %v", rotated.AuthMethods, want)
	}

	legacy := sampleSession(u)
	if _, err := store.CreateSession(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetSessionByID(ctx, legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuthMethods != nil {
		t.Fatalf("a session without methods reads back %v, want nil", got.AuthMethods)
	}
}
