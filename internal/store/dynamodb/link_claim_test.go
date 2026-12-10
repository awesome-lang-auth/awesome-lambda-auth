package dynamodb

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/nik2208/awesome-go-auth"
)

// TestLinkClaimThroughTheCore drives the core's claim of an unverified account
// (link-verify on the account-conflict path) against this store: everything
// the claim removes has to be removable here, and the sessions have to end
// through the per-account epoch, or the core refuses the link.
//
// The account is pre-registered the way a stranger would do it under lazy
// verification — password, session, authenticator, pending change of address
// to a mailbox of their own — and then claimed by whoever proves the address.
func TestLinkClaimThroughTheCore(t *testing.T) {
	t.Parallel()
	store, _ := newStore(t)
	ctx := context.Background()
	cfg := auth.DefaultConfig("a-test-signing-secret-of-at-least-32-bytes")
	cfg.EmailVerificationMode = auth.EmailVerificationModeLazy
	core, err := auth.NewWithConfig(cfg,
		auth.WithUserStore(store),
		auth.WithSessionStore(store),
		auth.WithOAuth(auth.OAuthWiring{
			Service:        auth.NewOAuthService(),
			LinkedAccounts: store.LinkedAccounts(),
			PendingLinks:   store.PendingLinks(),
			SiteURL:        "https://app.example.test",
		}),
	)
	if err != nil {
		t.Fatalf("auth.NewWithConfig: %v", err)
	}
	svc := core.Service()
	email := uniqueEmail("claim")
	const intruderPassword = "correct-horse-battery-1"
	user, _, err := svc.Register(ctx, auth.RegisterInput{Email: email, Password: intruderPassword})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	_, session, err := svc.Login(ctx, auth.LoginInput{Email: email, Password: intruderPassword})
	if err != nil {
		t.Fatalf("Login while unverified (lazy): %v", err)
	}
	if err := store.UpdateTOTPSecret(ctx, user.ID, user.TenantID, "JBSWY3DPEHPK3PXP", true); err != nil {
		t.Fatalf("UpdateTOTPSecret: %v", err)
	}
	if err := store.UpdateEmailChangeToken(ctx, user.ID, user.TenantID, uniqueEmail("intruder"), "hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("UpdateEmailChangeToken: %v", err)
	}

	// What the OAuth callback stashes on OAUTH_ACCOUNT_CONFLICT, under the
	// core's key.
	providerID := uniqueID("google")
	if err := store.PendingLinks().Save(ctx, "pending-link:"+email+"|google", auth.OAuthPendingMeta{
		Provider: "google", Email: email, ProviderAccountID: providerID, ExpiresAt: time.Now().Add(time.Hour),
	}, time.Hour); err != nil {
		t.Fatalf("stash the conflict: %v", err)
	}
	req, err := core.LinkRequest(ctx, auth.LinkRequestInput{Email: email, Provider: "google"})
	if err != nil {
		t.Fatalf("LinkRequest: %v", err)
	}
	if _, err := core.LinkVerify(ctx, auth.LinkVerifyInput{Token: req.Token}); err != nil {
		t.Fatalf("LinkVerify: %v", err)
	}

	if _, _, err := svc.Login(ctx, auth.LoginInput{Email: email, Password: intruderPassword}); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Errorf("the pre-registrant's password still signs in: %v", err)
	}
	if _, err := svc.Refresh(ctx, session.RefreshToken); err == nil {
		t.Error("the pre-registrant's session still refreshes")
	}
	stored, err := store.GetUserByID(ctx, user.ID, user.TenantID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if stored.PasswordHash != "" || stored.IsTOTPEnabled || stored.TOTPSecret != "" || stored.PendingEmail != "" {
		t.Errorf("the claim left the pre-registrant's credentials: password %t, totp %t/%t, pending email %q",
			stored.PasswordHash != "", stored.IsTOTPEnabled, stored.TOTPSecret != "", stored.PendingEmail)
	}
	if !stored.IsEmailVerified {
		t.Error("the address the link proved is not marked verified")
	}
	if link, err := store.LinkedAccounts().FindByProvider(ctx, "google", providerID); err != nil || link.UserID != user.ID {
		t.Errorf("the provider identity is not bound to the account: %+v, %v", link, err)
	}
}
