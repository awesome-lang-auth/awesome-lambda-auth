package contract

// email.verification.mode, declared with AWESOME_AUTH_CONTRACT_EMAIL_VERIFICATION
// (realm_test.go) and verified from outside: under strict a fresh account's
// password login is refused with 403 EMAIL_NOT_VERIFIED and no session, in
// cookie and bearer mode; under lazy it signs in and GET /me says the address
// is not verified. The suite cannot read the verification mail, so the step
// after it — the link, then the login — is the binary's own test
// (cmd/auth/email_verification_test.go).

import (
	"fmt"
	"testing"
)

// CapEmailVerificationStrict is the declared strict mode, verified with a
// fresh account.
const CapEmailVerificationStrict Capability = "email-verification-strict"

// CapEmailVerificationLazy is the declared lazy mode, verified with a fresh
// account.
const CapEmailVerificationLazy Capability = "email-verification-lazy"

func init() {
	registerCapability(capabilityDecl{
		Name:    CapEmailVerificationStrict,
		Settles: []Capability{CapEmailVerificationLazy},
		Stage:   stageProbed,
		Probe: func(t *testing.T, p *probeRun) {
			r := p.Env.Realm
			notDeclared := func(mode string) capability {
				return capability{state: capAbsent, why: fmt.Sprintf("not declared: set %s=%s", EmailVerificationEnv, mode)}
			}
			if r.verification != emailVerificationStrict && r.verification != emailVerificationLazy {
				p.Set(CapEmailVerificationStrict, notDeclared(emailVerificationStrict))
				p.Set(CapEmailVerificationLazy, notDeclared(emailVerificationLazy))
				return
			}
			if r.closed {
				why := "a closed realm registers no fresh account to probe the mode with"
				p.Set(CapEmailVerificationStrict, capability{state: capAbsent, why: why})
				p.Set(CapEmailVerificationLazy, capability{state: capAbsent, why: why})
				return
			}
			fresh := p.Env.registerFresh(t)
			login := p.Env.NewClient().POST(t, "/login", body{"email": fresh.Email, "password": fresh.Password})
			if r.verification == emailVerificationStrict {
				p.Set(CapEmailVerificationLazy, notDeclared(emailVerificationLazy))
				if login.Status == 403 && login.obj(t)["code"] == "EMAIL_NOT_VERIFIED" {
					p.Set(CapEmailVerificationStrict, capability{state: capOn, why: "a fresh account's password login answered 403 EMAIL_NOT_VERIFIED"})
					return
				}
				p.Set(CapEmailVerificationStrict, capability{state: capBroken, why: "declared strict, and a fresh account's password login is not 403 EMAIL_NOT_VERIFIED " +
					"(a self-registered address counts as verified): " + login.where()})
				return
			}
			p.Set(CapEmailVerificationStrict, notDeclared(emailVerificationStrict))
			if login.Status != 200 {
				p.Set(CapEmailVerificationLazy, capability{state: capBroken, why: "declared lazy, and a fresh account's password login did not sign in: " + login.where()})
				return
			}
			p.Set(CapEmailVerificationLazy, capability{state: capOn, why: "a fresh account's password login signed in"})
		},
	})

	register(
		Case{
			Name: "email-verification/strict-refuses-a-fresh-login",
			Doc: "email.verification.mode strict — a self-registered address is not verified: its password login answers " +
				"403 {\"code\":\"EMAIL_NOT_VERIFIED\"} with no token in the body and no session cookie, in cookie and bearer mode, " +
				"and the registration itself opened no session (core register-issues-a-session: the gate wins)",
			Needs: []Capability{CapEmailVerificationStrict},
			Run: func(t *testing.T, e *Env) {
				for _, mode := range []struct {
					name string
					opts []reqOpt
				}{{"cookie", nil}, {"bearer", []reqOpt{BearerStrategy()}}} {
					acct := randomAccount()
					c := e.NewClient()
					reg := c.POST(t, "/register", body{"email": acct.Email, "password": acct.Password}, mode.opts...)
					reg.mustStatusIn(t, 200, 201)
					login := c.POST(t, "/login", body{"email": acct.Email, "password": acct.Password}, mode.opts...)
					login.mustStatus(t, 403)
					m := login.obj(t)
					if m["code"] != "EMAIL_NOT_VERIFIED" {
						t.Errorf("%s mode: want code EMAIL_NOT_VERIFIED, got %v\n  %s", mode.name, m["code"], login.where())
					}
					for _, credential := range []string{"accessToken", "refreshToken"} {
						if _, leaked := m[credential]; leaked {
							t.Errorf("%s mode: the refused login carries %s\n  %s", mode.name, credential, login.where())
						}
						if ck := login.cookie(credential); ck != nil {
							t.Errorf("%s mode: the refused login set %s\n  %s", mode.name, ck.Name, login.where())
						}
						if ck := reg.cookie(credential); ck != nil {
							t.Errorf("%s mode: the registration of an unverified account set %s\n  %s", mode.name, ck.Name, reg.where())
						}
					}
					if mode.opts == nil {
						c.GET(t, "/me").mustCodelessError(t, 403, "No access token provided")
					}
				}
			},
		},

		Case{
			Name: "email-verification/lazy-signs-in-unverified",
			Doc: "email.verification.mode lazy — a self-registered account signs in, GET /me says isEmailVerified false until " +
				"the link is used, and the authenticated POST /send-verification-email answers 200",
			Needs: []Capability{CapEmailVerificationLazy},
			Run: func(t *testing.T, e *Env) {
				acct := randomAccount()
				c := e.NewClient()
				c.POST(t, "/register", body{"email": acct.Email, "password": acct.Password}).mustStatusIn(t, 200, 201)
				c.POST(t, "/login", body{"email": acct.Email, "password": acct.Password}).mustStatus(t, 200)
				me := c.GET(t, "/me")
				me.mustStatus(t, 200)
				if me.obj(t)["isEmailVerified"] != false {
					t.Errorf("lazy: GET /me says isEmailVerified %v before the link was used\n  %s", me.obj(t)["isEmailVerified"], me.where())
				}
				c.POST(t, "/send-verification-email", body{}, CSRF()).mustStatus(t, 200)
			},
		},
	)
}
