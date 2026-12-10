package config

import (
	"fmt"
	"sort"
	"strings"
)

// Severity distinguishes a problem that refuses the deployment from one that is
// merely worth reading in the deployment log.
type Severity string

// Severity values.
const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Where a value came from. Anything else in Diagnostic.Source is the name of the
// AWESOME_AUTH_* variable that supplied it.
const (
	SourceDefault  = "default"
	SourceDocument = "config document"
)

// Refuse-to-start rule identifiers, matching the table in spec §2. They are
// part of the operator-visible contract: an error line carries the rule ID so a
// search for "RS-5" lands on the documentation that explains it.
const (
	RuleSecrets            = "RS-1"
	RuleInsecureCookieMode = "RS-2"
	RuleCSRFDisabled       = "RS-3"
	RuleIDProviderKeys     = "RS-4"
	RuleSameSiteNone       = "RS-5"
	RuleAdminUnguarded     = "RS-6"
	RuleResourceServerJWKS = "RS-8"
	RuleTTLSyntax          = "RS-9"
	RuleFirstUserListUsers = "RS-10"
	RuleOAuthIncomplete    = "RS-11"
	RuleMemoryStore        = "RS-12"

	// RuleMigrationIncomplete is not in the §2 table: the spec was extracted
	// from a reference that has no migration block, so there was nothing to
	// number. It takes the next free identifier rather than a name of its own
	// because it is the same kind of rule as the twelve above — a combination of
	// individually valid values that would deploy and then be wrong — and an
	// operator who searches for "RS-13" should land on it exactly as they land
	// on RS-5.
	RuleMigrationIncomplete = "RS-13"

	// RuleToolsSSEDistributor and RuleToolsInboundWebhooks are not in the §2
	// table for the reason RS-13 is not: the table was extracted from a
	// reference that either has the capability in process — the SSE
	// distributor is an object the host constructs, the inbound-webhook script
	// runs in a vm inside the router — or lets the host mount nothing. On this
	// runtime both are transports a later block supplies (D9c puts the stream
	// on a Function URL with a distributor, D9d runs the script in a Lambda of
	// its own), and until each lands a document that asks for one describes a
	// deployment this build cannot be. They take the next two free identifiers
	// because they are the same kind of rule as the thirteen above — a valid
	// value that would deploy and then be wrong — and are refusals rather than
	// warnings because the failure each prevents is silent: a manager with no
	// distributor reaches only its own execution environment, and a webhook
	// with a script and no runner answers 400 to a provider that redelivers
	// forever. Both change on the day their transport lands, and the rule text
	// names that day. D9d's did: RS-15 now refuses inbound webhooks only when
	// no tools.inboundWebhooks.scriptRunnerFunction names the runner, which is
	// the same failure with a remedy that can finally be written down, so it
	// kept its number. D9c's did too: RS-14 now refuses only the distributors
	// this build does not implement (redis, sns) and the dynamodb event log on
	// a driver with no table to hold it, and kept its number for the same
	// reason. Neither retires.
	RuleToolsSSEDistributor  = "RS-14"
	RuleToolsInboundWebhooks = "RS-15"

	// RuleToolsAuthUnset is the rule about who may reach the tools routes, and
	// unlike the two above it never waited on a transport. RS-16
	// refuses an enabled tools block that never says tools.auth, because the
	// only value silence could resolve to is the reference's — no guard at all
	// — and the imported core declined exactly that default on purpose
	// (tools-router-requires-an-explicit-guard-decision). The §2 table was
	// extracted from a reference whose router is open when the host passes no
	// middleware, so there was nothing to number there; the row it has now was
	// written from this rule, as RS-13's was. docs/spec/decisions.md D-21
	// records it.
	RuleToolsAuthUnset = "RS-16"

	// RS-14 to RS-16 are the tools block's, above: D9a numbered them first,
	// so the admin surface takes the two after them.
	//
	// RuleFirstUserRandomIDs refuses admin.accessPolicy: first-user on every
	// driver, because the policy's premise does not hold here. The reference
	// grants "the first registered user", meaning whoever listUsers(1, 0)
	// returns first, and that is the first registered user only under
	// monotonic ids. The core's ids are 128 random bits (newID, security.go),
	// the listers order by id, and so the console goes to whoever holds the
	// LOWEST RANDOM id -- which changes hands every time a later registrant
	// draws a lower one, through a route anybody can call. RS-10 already refuses
	// the policy on a driver that cannot list at all; this one refuses it on the
	// drivers that can, for the reason that what they list is not what the
	// policy assumes. cmd/auth/deviations.go admin-first-user-policy-is-refused
	// carries the argument and names the day it retires.
	RuleFirstUserRandomIDs = "RS-17"

	// RuleAdminCrossSiteCookie refuses the admin console under a session policy
	// beside cookies.sameSite: none. The console sits outside the CSRF chain by
	// design -- the vendored SPA posts to <admin>/login as JSON with no CSRF
	// header, so a double-submit check would refuse every login it makes -- and
	// the guard accepts the ordinary access-token cookie, so the cookie's
	// SameSite attribute is the only thing between a cross-site form post and
	// every admin write, POST <admin>/users/{id}/promote included. RS-5 makes
	// `none` need Secure; this one makes it and the console exclusive.
	RuleAdminCrossSiteCookie = "RS-18"

	// RuleClosedRegistrationOAuth refuses registration.closed beside an OAuth
	// provider whose callback still creates accounts for anyone:
	// oauth.provisioning.autoCreate on, which is its default, with no
	// allowedEmailDomains to narrow it, or narrowed by domain while
	// oauth.provisioning.requireVerifiedEmail is off, so that the domain is
	// matched on whatever address the provider asserts. Closing POST
	// <prefix>/register closes one of two self-registration doors (the core
	// says so on HTTPConfig.ClosedRegistration), and a realm configured as
	// invite-only whose Sign-in-with-Google signs up the whole internet is the
	// silent misconfiguration this table exists for. A product rule: the
	// reference has no closed-registration knob to combine with anything.
	RuleClosedRegistrationOAuth = "RS-19"

	// RuleTwoFactorRequiredSignIn refuses twoFactor.required beside a sign-in
	// that cannot be held to the second factor: an OAuth provider, whose
	// callback the imported core completes with a session and no second-factor
	// branch; the two console credentials whose only door is
	// POST <admin>/login — admin.rootUser and admin.bootstrapSecret — which
	// the product does not serve under the policy; and an open console
	// (admin.accessPolicy: open), which asks for no credential at all. The
	// passwordless routes, /link-verify's loginAfterLinking and
	// POST <admin>/login itself are held to the policy at request time instead
	// (cmd/auth secondFactorGate), so they are not refused here. A product
	// rule: the reference has no deployment-level 2FA policy (core
	// config-require2fa-is-a-system-policy-term).
	RuleTwoFactorRequiredSignIn = "RS-20"

	// RuleClosedRegistrationDualRead refuses registration.closed beside
	// stores.migration.mode: dual-read. Dual-read creates the local account
	// for any address the source pool holds on an unauthenticated lookup — a
	// POST <prefix>/login or /forgot-password naming it — and the pool's own
	// state is not consulted: a user disabled or unconfirmed in the pool is
	// provisioned like any other, and on a pool that allows self sign-up the
	// pool's sign-up becomes this realm's. So the realm would not be closed
	// for the length of the migration window, whatever registration.closed
	// says. A product rule: the reference has neither knob.
	RuleClosedRegistrationDualRead = "RS-21"

	// RuleOAuthEmailLink refuses oauth.provisioning.onEmailMatch: link beside a
	// configured provider unless oauth.provisioning.allowLinkOnEmailMatch opts
	// in and requireVerifiedEmail is on. link binds an identity a provider
	// asserts to the account that already holds the address, with no proof
	// from the account's side: the account-takeover shape the reference's own
	// store interface warns about (user-store.interface.ts:105-119) and its
	// README forbids ("never auto-link two accounts just because they share an
	// email"). A product rule: the reference has no provisioning policy.
	RuleOAuthEmailLink = "RS-22"

	// RuleSchemaVersion is not in the §2 table because §4 states it separately:
	// a document whose major version this build does not know refuses to start
	// with the same posture as any §2 rule.
	RuleSchemaVersion = "SCHEMA"

	// RuleUnimplemented marks a knob that is validated but not yet wired in this
	// phase. Reported as an error, not swallowed: an operator who configures
	// something that does nothing has to be told.
	RuleUnimplemented = "PHASE"

	// RuleStoreRequired marks the cross-store requirements of spec §1.17 — a
	// feature switched on whose backing store is disabled.
	RuleStoreRequired = "STORE"

	// RulePlaintextSecret marks a secret written literally into the
	// configuration document, which the secrets rule of spec §1 forbids.
	RulePlaintextSecret = "SECRET"

	// RuleIdentityModeConflict marks the one pair of domains that cannot both
	// describe one deployment: identity-provider mode, which mounts an
	// endpoint that takes a password and mints tokens, and resource-server
	// mode, whose whole purpose is that no such endpoint exists here.
	RuleIdentityModeConflict = "IDENTITY"
)

// Diagnostic is one configuration problem, aimed at an operator reading a single
// CloudWatch line at 3am with no source checkout: it names the knob by its
// dotted path, says where the offending value came from, what is wrong and what
// to do instead.
type Diagnostic struct {
	// Severity is SeverityError (refuse to start) or SeverityWarning.
	Severity Severity

	// Path is the dotted path of the offending knob, e.g.
	// "security.jwt.refreshTokenSecret". Empty only for a problem that is not
	// attributable to a single knob.
	Path string

	// Rule is the refuse-to-start rule identifier when one fired, e.g. "RS-5".
	Rule string

	// Source is SourceDefault, SourceDocument or the name of the environment
	// variable that supplied the value.
	Source string

	// Problem states what is wrong, in the present tense.
	Problem string

	// Remedy states what to do about it, imperatively.
	Remedy string
}

// Error renders the diagnostic as one self-contained line.
func (d Diagnostic) Error() string {
	var b strings.Builder
	b.WriteString("config: ")
	if d.Path != "" {
		b.WriteString(d.Path)
		b.WriteString(": ")
	}
	b.WriteString(d.Problem)
	if d.Source != "" && d.Source != SourceDefault {
		fmt.Fprintf(&b, " (value from %s)", d.Source)
	}
	if d.Remedy != "" {
		b.WriteString(" -- ")
		b.WriteString(d.Remedy)
	}
	if d.Rule != "" {
		fmt.Fprintf(&b, " [%s]", d.Rule)
	}
	return b.String()
}

// ValidationError aggregates every problem found in one pass. Load reports all
// of them at once on purpose: a deploy cycle per typo is not an acceptable way
// to configure a product.
type ValidationError struct {
	Diagnostics []Diagnostic
}

// Error lists every diagnostic, one self-contained line each, so that whichever
// line an operator happens to see is actionable on its own.
func (e *ValidationError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "config: refusing to start: %d problem(s) in the configuration", len(e.Diagnostics))
	for _, d := range e.Diagnostics {
		b.WriteString("\n")
		b.WriteString(d.Error())
	}
	return b.String()
}

// Unwrap exposes the individual diagnostics to errors.Is and errors.As.
func (e *ValidationError) Unwrap() []error {
	out := make([]error, len(e.Diagnostics))
	for i, d := range e.Diagnostics {
		out[i] = d
	}
	return out
}

// Rule returns the first diagnostic raised by the named rule, or nil. Tests and
// deployment tooling use it to assert on a specific rule rather than on the mere
// existence of an error.
func (e *ValidationError) Rule(rule string) *Diagnostic {
	for i := range e.Diagnostics {
		if e.Diagnostics[i].Rule == rule {
			return &e.Diagnostics[i]
		}
	}
	return nil
}

// HasRule reports whether the named rule fired.
func (e *ValidationError) HasRule(rule string) bool {
	return e.Rule(rule) != nil
}

// Paths returns the dotted paths of every diagnostic, deduplicated and sorted.
func (e *ValidationError) Paths() []string {
	seen := make(map[string]struct{}, len(e.Diagnostics))
	out := make([]string, 0, len(e.Diagnostics))
	for _, d := range e.Diagnostics {
		if _, dup := seen[d.Path]; dup {
			continue
		}
		seen[d.Path] = struct{}{}
		out = append(out, d.Path)
	}
	sort.Strings(out)
	return out
}

// diagnostics accumulates problems during a Load pass.
type diagnostics struct {
	cfg  *Config
	list []Diagnostic
}

// errf records a refuse-to-start problem at path. rule may be empty for plain
// type or range validation, which has no §2 rule ID.
func (d *diagnostics) errf(rule, path, problem, remedy string) {
	source := SourceDefault
	if d.cfg != nil {
		source = d.cfg.Source(path)
	}
	d.list = append(d.list, Diagnostic{
		Severity: SeverityError,
		Path:     path,
		Rule:     rule,
		Source:   source,
		Problem:  problem,
		Remedy:   remedy,
	})
}

func (d *diagnostics) err() error {
	if len(d.list) == 0 {
		return nil
	}
	// Stable, path-ordered output so the same broken document always produces
	// the same log, which is what makes a deployment diff readable.
	list := make([]Diagnostic, len(d.list))
	copy(list, d.list)
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Path != list[j].Path {
			return list[i].Path < list[j].Path
		}
		return list[i].Rule < list[j].Rule
	})
	return &ValidationError{Diagnostics: list}
}
