package config

import (
	"strings"
	"testing"
)

// TestRefuseToStartRules is one case per rule in spec §2, each asserting the
// specific rule identifier and the specific knob it fired on. Asserting only
// "Load returned an error" would pass even if the rule under test never ran,
// because these configurations are broken in a way that something else might
// also notice.
func TestRefuseToStartRules(t *testing.T) {
	cases := []struct {
		name string

		// mutate breaks exactly one thing in the base document.
		mutate func(Document)

		// env replaces the base environment when non-nil.
		env map[string]string

		// allowUnimplemented is set for the cases whose knob belongs to a domain
		// P1 does not wire yet, so the phase-gap check does not mask the rule.
		allowUnimplemented bool

		capabilities func(string) StoreCapabilities

		wantRule string
		wantPath string

		// wantMessage is a fragment the diagnostic must contain, to pin that the
		// operator is told what actually goes wrong rather than just which knob.
		wantMessage string
	}{
		{
			name:        "RS-1 access secret missing",
			env:         map[string]string{"AWESOME_AUTH_JWT_REFRESH_SECRET": strings.Repeat("b", 40)},
			wantRule:    RuleSecrets,
			wantPath:    "security.jwt.accessTokenSecret",
			wantMessage: "missing",
		},
		{
			name: "RS-1 secret too short",
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":  "too-short",
				"AWESOME_AUTH_JWT_REFRESH_SECRET": strings.Repeat("b", 40),
			},
			wantRule:    RuleSecrets,
			wantPath:    "security.jwt.accessTokenSecret",
			wantMessage: "below the 32-character minimum",
		},
		{
			name: "RS-1 access and refresh secrets identical",
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":  strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET": strings.Repeat("a", 40),
			},
			wantRule:    RuleSecrets,
			wantPath:    "security.jwt.refreshTokenSecret",
			wantMessage: "identical",
		},
		{
			name: "RS-2 cookie mode on an execute-api stage URL",
			mutate: func(doc Document) {
				set(doc, "deployment.publicUrl", "https://abc123.execute-api.eu-west-1.amazonaws.com/prod")
			},
			wantRule:    RuleInsecureCookieMode,
			wantPath:    "deployment.publicUrl",
			wantMessage: "shared AWS domain",
		},
		{
			name: "RS-2 cookie mode on a Function URL",
			mutate: func(doc Document) {
				set(doc, "deployment.publicUrl", "https://abc123.lambda-url.eu-west-1.on.aws/")
			},
			wantRule: RuleInsecureCookieMode,
			wantPath: "deployment.publicUrl",
		},
		{
			// RS-19: a closed realm whose OAuth callback signs up any account
			// at the provider. internal/config/realm_test.go walks the shapes
			// around it.
			name: "RS-19 closed registration beside a provider that creates accounts",
			mutate: func(doc Document) {
				set(doc, "registration.closed", true)
				googleProvider(doc)
			},
			env:         googleEnv(),
			wantRule:    RuleClosedRegistrationOAuth,
			wantPath:    "oauth.provisioning.autoCreate",
			wantMessage: "second sign-up form",
		},
		{
			// RS-20: twoFactor.required beside a sign-in the core completes
			// with no second factor. internal/config/realm_test.go walks the
			// three shapes.
			name: "RS-20 twoFactor.required beside an OAuth provider",
			mutate: func(doc Document) {
				set(doc, "twoFactor.required", true)
				googleProvider(doc)
			},
			env:         googleEnv(),
			wantRule:    RuleTwoFactorRequiredSignIn,
			wantPath:    "oauth.providers",
			wantMessage: "no second factor",
		},
		{
			// RS-21: a closed realm whose migration source provisions an
			// account on an unauthenticated lookup. internal/config
			// realm_test.go walks the shapes around it.
			name: "RS-21 closed registration beside a dual-read migration",
			mutate: func(doc Document) {
				set(doc, "registration.closed", true)
				set(doc, "stores.migration.source", MigrationSourceCognito)
				set(doc, "stores.migration.userPoolId", "eu-west-1_EXAMPLE00")
				set(doc, "stores.migration.region", "eu-west-1")
				set(doc, "stores.migration.mode", MigrationModeDualRead)
			},
			wantRule:    RuleClosedRegistrationDualRead,
			wantPath:    "stores.migration.mode",
			wantMessage: "unauthenticated lookup is a sign-up",
		},
		{
			name: "RS-3 CSRF disabled in cookie mode",
			mutate: func(doc Document) {
				set(doc, "security.csrf.enabled", false)
			},
			wantRule:    RuleCSRFDisabled,
			wantPath:    "security.csrf.enabled",
			wantMessage: "cross-site forgeable",
		},
		{
			name: "RS-4 identity provider enabled with no key material in production",
			mutate: func(doc Document) {
				set(doc, "deployment.environment", "production")
				set(doc, "idProvider.enabled", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleIDProviderKeys,
			wantPath:           "idProvider.privateKey",
			wantMessage:        "cold start",
		},
		{
			name: "RS-5 sameSite none without secure",
			mutate: func(doc Document) {
				set(doc, "cookies.sameSite", "none")
			},
			wantRule:    RuleSameSiteNone,
			wantPath:    "cookies.sameSite",
			wantMessage: "browser",
		},
		{
			name: "RS-6 admin surface with no guard",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleAdminUnguarded,
			wantPath:           "admin.accessPolicy",
			wantMessage:        "open to anyone",
		},
		{
			name: "RS-8 resource server without a JWKS URL",
			mutate: func(doc Document) {
				set(doc, "resourceServer.enabled", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleResourceServerJWKS,
			wantPath:           "resourceServer.jwksUrl",
			wantMessage:        "no JWKS URL",
		},
		{
			name: "RS-8 resource server with a non-https JWKS URL",
			mutate: func(doc Document) {
				set(doc, "resourceServer.enabled", true)
				set(doc, "resourceServer.jwksUrl", "http://idp.example.com/jwks.json")
			},
			allowUnimplemented: true,
			wantRule:           RuleResourceServerJWKS,
			wantPath:           "resourceServer.jwksUrl",
		},
		{
			name: "RS-9 unparseable access token TTL",
			mutate: func(doc Document) {
				set(doc, "security.jwt.accessTokenTtl", "1h30m")
			},
			wantRule:    RuleTTLSyntax,
			wantPath:    "security.jwt.accessTokenTtl",
			wantMessage: "ms-syntax",
		},
		{
			name: "RS-9 unparseable refresh token TTL",
			mutate: func(doc Document) {
				set(doc, "security.jwt.refreshTokenTtl", "one week")
			},
			wantRule: RuleTTLSyntax,
			wantPath: "security.jwt.refreshTokenTtl",
		},
		{
			name: "RS-10 first-user policy on a driver that cannot list users",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
				set(doc, "admin.accessPolicy", "first-user")
			},
			allowUnimplemented: true,
			capabilities:       func(string) StoreCapabilities { return StoreCapabilities{ListUsers: false} },
			wantRule:           RuleFirstUserListUsers,
			wantPath:           "admin.accessPolicy",
			wantMessage:        "enumerate users",
		},
		{
			// Two rules fire on this document, RS-10 above for the driver and
			// RS-17 for the ids, and each names its own reason.
			name: "RS-17 first-user policy elects the lowest random id, on every driver",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
				set(doc, "admin.accessPolicy", "first-user")
			},
			allowUnimplemented: true,
			capabilities:       func(string) StoreCapabilities { return StoreCapabilities{ListUsers: true} },
			wantRule:           RuleFirstUserRandomIDs,
			wantPath:           "admin.accessPolicy",
			wantMessage:        "lowest random id",
		},
		{
			name: "RS-18 admin console under a session policy with sameSite none",
			mutate: func(doc Document) {
				set(doc, "cookies.sameSite", "none")
				set(doc, "cookies.secure", true)
				set(doc, "admin.enabled", true)
				set(doc, "admin.accessPolicy", "is-admin-flag")
			},
			allowUnimplemented: true,
			wantRule:           RuleAdminCrossSiteCookie,
			wantPath:           "cookies.sameSite",
			wantMessage:        "promote",
		},
		{
			name: "RS-6 a bootstrap secret too short to be one",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
				set(doc, "admin.accessPolicy", "is-admin-flag")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":      strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":     strings.Repeat("b", 40),
				"AWESOME_AUTH_ADMIN_BOOTSTRAP_SECRET": "hunter2",
			},
			allowUnimplemented: true,
			wantRule:           RuleAdminUnguarded,
			wantPath:           "admin.bootstrapSecret",
			wantMessage:        "below the 32-character minimum",
		},
		{
			name: "RS-11 incomplete oauth provider block",
			mutate: func(doc Document) {
				set(doc, "email.siteUrls", []any{"https://app.example.com"})
				set(doc, "stores.enable.linkedAccounts", true)
				set(doc, "stores.enable.pendingLinks", true) // the default onEmailMatch, conflict, stashes
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
			},
			wantRule:    RuleOAuthIncomplete,
			wantPath:    "oauth.providers.google",
			wantMessage: "clientSecret, callbackUrl",
		},
		{
			// reference-issues N1: with nothing to allowlist, the callback
			// honours whatever origin the state names — and the callback is the
			// route that answers with a fresh session in a Set-Cookie.
			//
			// Reported under the provider, because that is the block the
			// operator was writing when they triggered it; email.siteUrls and
			// http.cors.origins are named in the remedy, where they are the
			// answer rather than a place to go looking.
			name: "RS-11 a configured provider with an empty redirect allowlist",
			mutate: func(doc Document) {
				set(doc, "stores.enable.linkedAccounts", true)
				set(doc, "stores.enable.pendingLinks", true) // the default onEmailMatch, conflict, stashes
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
				set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":          strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":         strings.Repeat("b", 40),
				"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET": "google-client-secret",
			},
			wantRule:    RuleOAuthIncomplete,
			wantPath:    "oauth.providers.google",
			wantMessage: "redirect allowlist is empty",
		},
		{
			// The store defaults to off, and without it the core's callback
			// answers 501 NOT_IMPLEMENTED — after the browser has been sent to
			// the provider and the person has consented. A login nobody can
			// complete is a refusal, not a runtime surprise.
			name: "RS-11 a configured provider with the linked-accounts store disabled",
			mutate: func(doc Document) {
				set(doc, "email.siteUrls", []any{"https://app.example.com"})
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
				set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":          strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":         strings.Repeat("b", 40),
				"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET": "google-client-secret",
			},
			wantRule:    RuleOAuthIncomplete,
			wantPath:    "stores.enable.linkedAccounts",
			wantMessage: "501",
		},
		{
			// onEmailMatch: conflict stashes the conflict for /link-request to
			// pick up, and the stash lives in the pending-links store. Without
			// it the 302 to /account-conflict still goes out and resolves
			// nothing.
			name: "RS-11 onEmailMatch conflict with the pending-links store disabled",
			mutate: func(doc Document) {
				set(doc, "email.siteUrls", []any{"https://app.example.com"})
				set(doc, "stores.enable.linkedAccounts", true)
				set(doc, "oauth.provisioning.onEmailMatch", "conflict")
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
				set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":          strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":         strings.Repeat("b", 40),
				"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET": "google-client-secret",
			},
			wantRule:    RuleOAuthIncomplete,
			wantPath:    "oauth.provisioning.onEmailMatch",
			wantMessage: "stores.enable.pendingLinks",
		},
		{
			// onEmailMatch: link signs whoever a provider says owns an address
			// straight into the account holding it: the account-takeover shape
			// the reference's own store interface warns about. Beside a
			// configured provider it needs an explicit opt-in.
			name: "RS-22 onEmailMatch link beside an OAuth provider without the opt-in",
			mutate: func(doc Document) {
				set(doc, "email.siteUrls", []any{"https://app.example.com"})
				set(doc, "stores.enable.linkedAccounts", true)
				set(doc, "stores.enable.pendingLinks", true)
				set(doc, "oauth.provisioning.onEmailMatch", "link")
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
				set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":          strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":         strings.Repeat("b", 40),
				"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET": "google-client-secret",
			},
			wantRule:    RuleOAuthEmailLink,
			wantPath:    "oauth.provisioning.onEmailMatch",
			wantMessage: "oauth.provisioning.allowLinkOnEmailMatch",
		},
		{
			// Even opted in, a link is made only on an address the provider
			// vouched for: without requireVerifiedEmail a provider that says
			// nothing about the address would hand out the account.
			name: "RS-22 onEmailMatch link opted in without requireVerifiedEmail",
			mutate: func(doc Document) {
				set(doc, "email.siteUrls", []any{"https://app.example.com"})
				set(doc, "stores.enable.linkedAccounts", true)
				set(doc, "stores.enable.pendingLinks", true)
				set(doc, "oauth.provisioning.onEmailMatch", "link")
				set(doc, "oauth.provisioning.allowLinkOnEmailMatch", true)
				set(doc, "oauth.provisioning.requireVerifiedEmail", false)
				set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
				set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			},
			env: map[string]string{
				"AWESOME_AUTH_JWT_ACCESS_SECRET":          strings.Repeat("a", 40),
				"AWESOME_AUTH_JWT_REFRESH_SECRET":         strings.Repeat("b", 40),
				"AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET": "google-client-secret",
			},
			wantRule:    RuleOAuthEmailLink,
			wantPath:    "oauth.provisioning.requireVerifiedEmail",
			wantMessage: "email_verified",
		},
		{
			name: "an unknown oauth provisioning email-match mode",
			mutate: func(doc Document) {
				set(doc, "oauth.provisioning.onEmailMatch", "merge")
			},
			wantRule:    "",
			wantPath:    "oauth.provisioning.onEmailMatch",
			wantMessage: "not a valid value",
		},
		{
			name: "RS-12 memory store in production",
			mutate: func(doc Document) {
				set(doc, "deployment.environment", "production")
				set(doc, "stores.driver", "memory")
			},
			wantRule:    RuleMemoryStore,
			wantPath:    "stores.driver",
			wantMessage: "own disconnected copy",
		},
		// RS-13, one case per clause. Each one is a combination of individually
		// valid values that would deploy and then be wrong.
		{
			name: "RS-13 a migration knob with no source",
			mutate: func(doc Document) {
				set(doc, "stores.migration.userPoolId", "eu-west-1_EXAMPLE00")
			},
			wantRule:    RuleMigrationIncomplete,
			wantPath:    "stores.migration.source",
			wantMessage: "names no source",
		},
		{
			name: "RS-13 dual-read with no source",
			mutate: func(doc Document) {
				set(doc, "stores.migration.mode", MigrationModeDualRead)
			},
			wantRule:    RuleMigrationIncomplete,
			wantPath:    "stores.migration.source",
			wantMessage: "stores.migration.mode",
		},
		{
			name: "RS-13 a source with no user pool",
			mutate: func(doc Document) {
				set(doc, "stores.migration.source", MigrationSourceCognito)
			},
			wantRule:    RuleMigrationIncomplete,
			wantPath:    "stores.migration.userPoolId",
			wantMessage: "no directory to migrate from",
		},
		{
			name: "RS-13 a user pool with no region",
			mutate: func(doc Document) {
				set(doc, "stores.migration.source", MigrationSourceCognito)
				set(doc, "stores.migration.userPoolId", "eu-west-1_EXAMPLE00")
			},
			wantRule:    RuleMigrationIncomplete,
			wantPath:    "stores.migration.region",
			wantMessage: "addressed at this stack's own region",
		},
		{
			name: "RS-13 dual-read on a driver that cannot hold the marker",
			mutate: func(doc Document) {
				set(doc, "stores.migration.source", MigrationSourceCognito)
				set(doc, "stores.migration.userPoolId", "eu-west-1_EXAMPLE00")
				set(doc, "stores.migration.region", "eu-west-1")
				set(doc, "stores.migration.mode", MigrationModeDualRead)
			},
			capabilities: func(string) StoreCapabilities { return StoreCapabilities{ListUsers: true} },
			wantRule:     RuleMigrationIncomplete,
			wantPath:     "stores.migration.mode",
			wantMessage:  "re-provision the same person from the source",
		},
		{
			name: "RS-13 a verifier on a driver that cannot adopt the password",
			mutate: func(doc Document) {
				set(doc, "stores.migration.source", MigrationSourceCognito)
				set(doc, "stores.migration.userPoolId", "eu-west-1_EXAMPLE00")
				set(doc, "stores.migration.region", "eu-west-1")
				set(doc, "stores.migration.clientId", "exampleappclientid00000000")
			},
			capabilities: func(string) StoreCapabilities { return StoreCapabilities{ListUsers: true} },
			wantRule:     RuleMigrationIncomplete,
			wantPath:     "stores.migration.clientId",
			wantMessage:  "cannot hold the marker",
		},
		{
			name: "schemaVersion of an unknown major",
			mutate: func(doc Document) {
				doc["schemaVersion"] = 2
			},
			wantRule:    RuleSchemaVersion,
			wantPath:    "schemaVersion",
			wantMessage: "not understood by this build",
		},
		{
			name: "schemaVersion absent",
			mutate: func(doc Document) {
				delete(doc, "schemaVersion")
			},
			wantRule:    RuleSchemaVersion,
			wantPath:    "schemaVersion",
			wantMessage: "no schemaVersion",
		},
		{
			name: "session checking with the sessions store disabled",
			mutate: func(doc Document) {
				set(doc, "sessions.checkOn", "allcalls")
				set(doc, "stores.enable.sessions", false)
			},
			wantRule:    RuleStoreRequired,
			wantPath:    "stores.enable.sessions",
			wantMessage: "allcalls",
		},
		{
			name: "rbac access policy with the rbac store disabled",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
				set(doc, "admin.accessPolicy", "rbac:superadmin")
			},
			allowUnimplemented: true,
			wantRule:           RuleStoreRequired,
			wantPath:           "stores.enable.rbac",
		},
		{
			// The rule used to read `require2FA || len(enabledWebhookActions) > 0`,
			// which called this document unconfigured: the seed would have had
			// nowhere to go and nothing would have said so.
			name: "a runtime settings seed with the settings store disabled",
			mutate: func(doc Document) {
				set(doc, "runtimeSettings.lazyEmailVerificationGracePeriodDays", 30)
			},
			allowUnimplemented: true,
			wantRule:           RuleStoreRequired,
			wantPath:           "stores.enable.settings",
			wantMessage:        "runtime-mutable layer has nowhere to live",
		},
		{
			// The other half the old rule missed: an explicitly empty list is the
			// administrator switching every inbound-webhook action off, which the
			// core keeps distinct from "unset" all the way to the stored
			// document, and its length is zero.
			name: "an explicitly cleared webhook allowlist with the settings store disabled",
			mutate: func(doc Document) {
				set(doc, "runtimeSettings.enabledWebhookActions", []any{})
			},
			allowUnimplemented: true,
			wantRule:           RuleStoreRequired,
			wantPath:           "stores.enable.settings",
		},
		{
			name: "a plaintext secret in the document",
			mutate: func(doc Document) {
				set(doc, "security.jwt.accessTokenSecret", strings.Repeat("a", 40))
			},
			wantRule:    RulePlaintextSecret,
			wantPath:    "security.jwt.accessTokenSecret",
			wantMessage: "literal value",
		},

		// ── the tools block: what this build cannot serve, refused by name ──
		//
		// Every case below writes tools.inboundWebhooks.enabled: false unless
		// it is the case about that knob, because RS-15 would otherwise fire on
		// every one of them — the knob defaults to true, as the reference mounts
		// the route by default — and a case that passes because a *different*
		// rule refused the document proves nothing about its own.
		{
			// RS-14, the redis spelling. The endpoint is supplied so the
			// validator's own "no endpoint" diagnostic cannot be the one found.
			name: "RS-14 an SSE distributor this build cannot provide",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.sse.enabled", true)
				set(doc, "tools.sse.distributor.type", "redis")
				set(doc, "tools.sse.distributor.endpoint", "redis.internal:6379")
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsSSEDistributor,
			wantPath:           "tools.sse.distributor.type",
			wantMessage:        "not implemented in this product",
		},
		{
			// D9c: the one distributor the product implements is a partition
			// of the DynamoDB table, so it is refused on any other driver
			// rather than degrading to a per-process log that reaches one
			// execution environment.
			name: "RS-14 the dynamodb distributor on the memory driver",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.sse.enabled", true)
				set(doc, "tools.sse.distributor.type", "dynamodb")
				set(doc, "stores.driver", "memory")
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsSSEDistributor,
			wantPath:           "tools.sse.distributor.type",
			wantMessage:        "partition of the DynamoDB table",
		},
		{
			name: "the event log's poll interval above the back-off ceiling",
			mutate: func(doc Document) {
				set(doc, "tools.sse.pollIntervalMs", 6000)
			},
			wantRule:    "",
			wantPath:    "tools.sse.pollIntervalMs",
			wantMessage: "100-5000",
		},
		{
			name: "the event log's retention shorter than two connection segments",
			mutate: func(doc Document) {
				set(doc, "tools.sse.eventLogRetentionSeconds", 900)
			},
			wantRule:    "",
			wantPath:    "tools.sse.eventLogRetentionSeconds",
			wantMessage: "1800-604800",
		},
		{
			name: "the event log's replay limit at zero",
			mutate: func(doc Document) {
				set(doc, "tools.sse.replayLimit", 0)
			},
			wantRule:    "",
			wantPath:    "tools.sse.replayLimit",
			wantMessage: "1-10000",
		},
		{
			// The type is the statement of intent: a distributor configured
			// for a manager that is off is still one this build cannot honour
			// the day the manager is switched on, so tools.sse.enabled does not
			// gate the rule.
			name: "RS-14 fires with the SSE manager itself switched off",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.sse.distributor.type", "sns")
				set(doc, "tools.sse.distributor.topicArn", "example-topic")
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsSSEDistributor,
			wantPath:           "tools.sse.distributor.type",
		},
		{
			// RS-15 on the default: a document that enables the tools block and
			// says nothing about inbound webhooks is refused, and the remedy has
			// to name the line the operator has to write.
			name: "RS-15 inbound webhooks enabled by default with no runner",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "stores.enable.webhooks", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsInboundWebhooks,
			wantPath:           "tools.inboundWebhooks.enabled",
			wantMessage:        "tools.inboundWebhooks.enabled: false",
		},
		{
			// RS-15 since D9d: the remedy names the knob that satisfies it,
			// not only the one that switches the route off.
			name: "RS-15 names the script runner as the remedy",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", true)
				set(doc, "stores.enable.webhooks", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsInboundWebhooks,
			wantPath:           "tools.inboundWebhooks.enabled",
			wantMessage:        "tools.inboundWebhooks.scriptRunnerFunction",
		},
		{
			// A runner that is not a function name: shape only, the one
			// thing a cold start can check without calling it.
			name: "a script runner name with whitespace in it",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.scriptRunnerFunction", "my runner")
				set(doc, "stores.enable.webhooks", true)
			},
			allowUnimplemented: true,
			wantPath:           "tools.inboundWebhooks.scriptRunnerFunction",
			wantMessage:        "whitespace",
		},
		{
			// The apiKey posture verifies every key against the API-key store,
			// so a posture with no store behind it is a guard nobody can pass.
			name: "the apiKey posture with the API-key store disabled",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.auth", "apiKey")
			},
			allowUnimplemented: true,
			wantRule:           RuleStoreRequired,
			wantPath:           "stores.enable.apiKeys",
			wantMessage:        "apiKey",
		},
		{
			// The admin posture names a guard that exists only when the console
			// is configured.
			name: "the admin posture with the admin surface off",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.auth", "admin")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "tools.auth",
			wantMessage:        "admin.enabled is off",
		},
		{
			// An enabled tools block that never says who may reach it. There is
			// no default posture: the reference's is the open door, and silence
			// must not resolve to it (validateTools, RS-16).
			name: "RS-16 the tools block enabled with no access posture",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "stores.enable.telemetry", true)
				set(doc, "stores.enable.webhooks", true)
			},
			allowUnimplemented: true,
			wantRule:           RuleToolsAuthUnset,
			wantPath:           "tools.auth",
			wantMessage:        "tools.auth: none",
		},
		{
			// The same validator, from the admin side: the console's mount on
			// the api prefix itself (validateMounts).
			name: "the admin console mounted on the api prefix itself",
			mutate: func(doc Document) {
				set(doc, "admin.enabled", true)
				set(doc, "admin.basePath", "/auth")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "admin.basePath",
			wantMessage:        "http.apiPrefix itself",
		},
		{
			// The tools router as the deployment's catch-all.
			name: "the tools router mounted at the root",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.basePath", "/")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "tools.basePath",
			wantMessage:        "mounted at the root",
		},
		{
			// Under the prefix is supported (TestToolsIsWired loads
			// /auth/tools); the prefix itself is not, trailing slash or no.
			name: "the tools router mounted on the api prefix itself",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.basePath", "/auth/")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "tools.basePath",
			wantMessage:        "http.apiPrefix itself",
		},
		{
			// Above the prefix: the tools mount would contain the auth router,
			// and its CORS exemption would take every auth route out of the
			// layer (validateMounts).
			name: "the tools router mounted above the api prefix",
			mutate: func(doc Document) {
				set(doc, "http.apiPrefix", "/api/auth")
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "tools.basePath", "/api")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "tools.basePath",
			wantMessage:        "is above http.apiPrefix",
		},
		{
			// Two subtree routers on one mount is a duplicate ServeMux pattern,
			// which is a panic inside the adapter rather than a diagnostic.
			name: "the tools router mounted on the admin console's path",
			mutate: func(doc Document) {
				set(doc, "tools.enabled", true)
				set(doc, "tools.auth", "session")
				set(doc, "tools.inboundWebhooks.enabled", false)
				set(doc, "admin.enabled", true)
				set(doc, "tools.basePath", "/admin/tools")
			},
			allowUnimplemented: true,
			wantRule:           "",
			wantPath:           "tools.basePath",
			wantMessage:        "admin.basePath",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := baseDoc()
			if tc.mutate != nil {
				tc.mutate(doc)
			}
			env := tc.env
			if env == nil {
				env = baseEnv()
			}

			cfg, err := Load(t.Context(), Options{
				Document:           doc,
				Getenv:             getenvFrom(env),
				Capabilities:       tc.capabilities,
				AllowUnimplemented: tc.allowUnimplemented,
			})
			if cfg != nil {
				t.Fatalf("a refused configuration must not be returned, got %v", cfg)
			}
			d := requireRule(t, err, tc.wantRule, tc.wantPath)
			if tc.wantMessage != "" && !strings.Contains(d.Error(), tc.wantMessage) {
				t.Errorf("diagnostic does not mention %q:\n%s", tc.wantMessage, d.Error())
			}
		})
	}
}

// TestBaseConfigurationLoads is the control for the table above: if the base
// document did not load cleanly, every case in it could be passing for the wrong
// reason.
func TestBaseConfigurationLoads(t *testing.T) {
	cfg, err := Load(t.Context(), Options{Document: baseDoc(), Getenv: getenvFrom(baseEnv())})
	if err != nil {
		t.Fatalf("the base configuration must load cleanly:\n%v", err)
	}
	if cfg.AccessTokenSecret() != strings.Repeat("a", 40) {
		t.Errorf("access secret did not resolve from its documented environment variable")
	}
	if cfg.SecretSource("security.jwt.accessTokenSecret") != ResolverEnv {
		t.Errorf("secret source = %q, want %q", cfg.SecretSource("security.jwt.accessTokenSecret"), ResolverEnv)
	}
	// cookies.refreshTokenPath is derived from http.apiPrefix, fixing the
	// reference's TokenService-level '/auth/refresh' fallback.
	if cfg.Cookies.RefreshTokenPath != "/auth/refresh" {
		t.Errorf("cookies.refreshTokenPath = %q, want /auth/refresh", cfg.Cookies.RefreshTokenPath)
	}
}

// TestRefreshPathFollowsAPIPrefix pins the derivation, because a refresh cookie
// scoped to the wrong path is silently never sent and every refresh then 401s.
func TestRefreshPathFollowsAPIPrefix(t *testing.T) {
	doc := baseDoc()
	set(doc, "http.apiPrefix", "/identity")

	cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Cookies.RefreshTokenPath != "/identity/refresh" {
		t.Errorf("cookies.refreshTokenPath = %q, want /identity/refresh", cfg.Cookies.RefreshTokenPath)
	}
	if cfg.Docs.BasePath != "/identity" {
		t.Errorf("docs.basePath = %q, want the resolved api prefix", cfg.Docs.BasePath)
	}
}

// TestAllowInsecureCookieModeSuppressesRS2 pins the documented escape hatch, so
// that a dev stage on an execute-api URL can be deployed on purpose.
func TestAllowInsecureCookieModeSuppressesRS2(t *testing.T) {
	doc := baseDoc()
	set(doc, "deployment.environment", "development")
	set(doc, "deployment.publicUrl", "https://abc123.execute-api.eu-west-1.amazonaws.com/dev")
	set(doc, "cookies.allowInsecureCookieMode", true)

	cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
	if err != nil {
		t.Fatalf("the escape hatch should allow this configuration:\n%v", err)
	}
	if !cfg.Cookies.AllowInsecureCookieMode {
		t.Error("allowInsecureCookieMode did not survive layering")
	}
}

// TestResourceServerModeExemptsSigningSecrets: a resource server validates tokens
// minted elsewhere, so RS-1 must not demand local signing secrets from it.
func TestResourceServerModeExemptsSigningSecrets(t *testing.T) {
	doc := baseDoc()
	set(doc, "resourceServer.enabled", true)
	set(doc, "resourceServer.jwksUrl", "https://idp.example.com/.well-known/jwks.json")

	_, err := Load(t.Context(), Options{
		Document:           doc,
		Getenv:             getenvFrom(map[string]string{}),
		AllowUnimplemented: true,
	})
	if err != nil {
		t.Fatalf("resource-server mode must not require HS256 secrets:\n%v", err)
	}
}

// resourceServerWithAdmin is the combination the three tests below turn on: a
// stack that only validates tokens minted elsewhere, and also deploys the admin
// surface. Resource-server mode switches the auth-flow cookies off, but the admin
// login sets a session cookie of its own, so the cookie rules still apply to it.
func resourceServerWithAdmin() Document {
	doc := baseDoc()
	set(doc, "resourceServer.enabled", true)
	set(doc, "resourceServer.jwksUrl", "https://idp.example.com/.well-known/jwks.json")
	set(doc, "admin.enabled", true)
	set(doc, "admin.accessPolicy", "is-admin-flag")
	return doc
}

// TestAdminSurfaceKeepsTheCookieRulesInResourceServerMode: RS-3 protects the
// cookie-authenticated surfaces, and the admin one is the most privileged in the
// deployment. Exempting it because the auth-flow routes are absent would accept
// exactly the configuration the rule exists to refuse.
func TestAdminSurfaceKeepsTheCookieRulesInResourceServerMode(t *testing.T) {
	doc := resourceServerWithAdmin()
	set(doc, "security.csrf.enabled", false)

	_, err := Load(t.Context(), Options{
		Document:           doc,
		Getenv:             getenvFrom(baseEnv()),
		AllowUnimplemented: true,
	})
	requireRule(t, err, RuleCSRFDisabled, "security.csrf.enabled")
}

// TestAdminSurfaceKeepsRS2InResourceServerMode is the same argument for RS-2: an
// admin session cookie on a raw execute-api stage URL has the same broken scoping
// as any other.
func TestAdminSurfaceKeepsRS2InResourceServerMode(t *testing.T) {
	doc := resourceServerWithAdmin()
	set(doc, "deployment.publicUrl", "https://abc123.execute-api.eu-west-1.amazonaws.com/prod")

	_, err := Load(t.Context(), Options{
		Document:           doc,
		Getenv:             getenvFrom(baseEnv()),
		AllowUnimplemented: true,
	})
	requireRule(t, err, RuleInsecureCookieMode, "deployment.publicUrl")
}

// TestAdminGuardRequiresTheAccessSecret is RS-7, which the spec folds into RS-1
// because the admin guard verifies the access token with
// security.jwt.accessTokenSecret. Resource-server mode needs no signing secret of
// its own, so the fold has to survive the exemption or the admin surface comes up
// authenticating nobody — the silent failure §2 records against the reference.
func TestAdminGuardRequiresTheAccessSecret(t *testing.T) {
	_, err := Load(t.Context(), Options{
		Document:           resourceServerWithAdmin(),
		Getenv:             getenvFrom(map[string]string{}),
		AllowUnimplemented: true,
	})
	requireRule(t, err, RuleSecrets, "security.jwt.accessTokenSecret")

	// Only the access secret: nothing here mints or verifies a refresh token.
	ve := validationError(t, err)
	for _, d := range ve.Diagnostics {
		if d.Path == "security.jwt.refreshTokenSecret" {
			t.Errorf("resource-server mode must not demand a refresh secret: %s", d.Error())
		}
	}

	// An open policy verifies nothing, so it stays exempt.
	doc := resourceServerWithAdmin()
	set(doc, "admin.accessPolicy", "open")
	if _, err := Load(t.Context(), Options{
		Document:           doc,
		Getenv:             getenvFrom(map[string]string{}),
		AllowUnimplemented: true,
	}); err != nil {
		t.Fatalf("an open admin policy verifies no token and needs no secret:\n%v", err)
	}
}

// TestRS2SeesThroughHostSpellings: the suffix match decides whether a deployment
// controls its own host, so anything that is the same host written differently has
// to reach it in the same shape. A root-label trailing dot is legal DNS, is
// accepted by API Gateway and by every browser, and left in place it turned RS-2
// off completely.
func TestRS2SeesThroughHostSpellings(t *testing.T) {
	for _, publicURL := range []string{
		"https://abc123.execute-api.eu-west-1.amazonaws.com/prod",
		"https://abc123.execute-api.eu-west-1.amazonaws.com./prod",
		"https://abc123.EXECUTE-API.eu-west-1.AmazonAWS.CoM/prod",
		"https://abc123.execute-api.eu-west-1.amazonaws.com:443/prod",
		"https://abc123.lambda-url.eu-west-1.on.aws./",
	} {
		t.Run(publicURL, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "deployment.publicUrl", publicURL)
			_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
			requireRule(t, err, RuleInsecureCookieMode, "deployment.publicUrl")
		})
	}

	// The control: a host the deployment does own must still pass, including one
	// that merely ends in something similar.
	for _, publicURL := range []string{
		"https://auth.example.com",
		"https://auth.example.com.",
		"https://not-amazonaws.com",
	} {
		t.Run("allowed/"+publicURL, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "deployment.publicUrl", publicURL)
			if _, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())}); err != nil {
				t.Fatalf("a custom domain must not trip RS-2:\n%v", err)
			}
		})
	}
}

// TestAllRulesAreReportedTogether: an operator fixing a broken deployment gets the
// whole list, not one problem per deploy cycle.
// TestOAuthRedirectAllowlistAcceptsEitherSource: RS-11 asks for an allowlist,
// not for one particular knob. The reference builds it from both
// (buildAllowedOrigins, auth.router.ts:213-219), so a deployment that lists its
// front-end origins under http.cors.origins has already answered the question.
func TestOAuthRedirectAllowlistAcceptsEitherSource(t *testing.T) {
	env := baseEnv()
	env["AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET"] = "google-client-secret"

	for _, tc := range []struct {
		name   string
		mutate func(Document)
	}{
		{"email.siteUrls", func(doc Document) {
			set(doc, "email.siteUrls", []any{"https://app.example.com"})
		}},
		{"http.cors.origins", func(doc Document) {
			set(doc, "http.cors.origins", []any{"https://app.example.com"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "stores.enable.linkedAccounts", true)
			// The default onEmailMatch, conflict, stashes for /link-request.
			set(doc, "stores.enable.pendingLinks", true)
			set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
			set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
			tc.mutate(doc)

			cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
			if err != nil {
				t.Fatalf("%s supplies the redirect allowlist, so this must load:\n%v", tc.name, err)
			}
			if got := cfg.RedirectOrigins(); len(got) != 1 || got[0] != "https://app.example.com" {
				t.Errorf("RedirectOrigins() = %v, want the one configured origin", got)
			}
		})
	}
}

// TestOAuthEmailLinkLoadsOnlyWhenOptedIn: RS-22 refuses onEmailMatch: link
// beside a provider unless the document opts in and demands a provider-verified
// address; with both it loads. With no provider the mode governs nothing and is
// not refused.
func TestOAuthEmailLinkLoadsOnlyWhenOptedIn(t *testing.T) {
	env := baseEnv()
	env["AWESOME_AUTH_OAUTH_GOOGLE_CLIENT_SECRET"] = "google-client-secret"

	doc := baseDoc()
	set(doc, "email.siteUrls", []any{"https://app.example.com"})
	set(doc, "stores.enable.linkedAccounts", true)
	set(doc, "stores.enable.pendingLinks", true) // the default onEmailMatch, conflict, stashes
	set(doc, "oauth.provisioning.onEmailMatch", "link")
	set(doc, "oauth.provisioning.allowLinkOnEmailMatch", true)
	set(doc, "oauth.provisioning.requireVerifiedEmail", true)
	set(doc, "oauth.providers.google.clientId", "123.apps.googleusercontent.com")
	set(doc, "oauth.providers.google.callbackUrl", "https://auth.example.com/auth/oauth/google/callback")
	if _, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)}); err != nil {
		t.Fatalf("link, opted in, on verified addresses must load:\n%v", err)
	}

	noProvider := baseDoc()
	set(noProvider, "oauth.provisioning.onEmailMatch", "link")
	if _, err := Load(t.Context(), Options{Document: noProvider, Getenv: getenvFrom(baseEnv())}); err != nil {
		t.Fatalf("link with no provider governs nothing and must load:\n%v", err)
	}
}

// TestGenericProviderEndpointsAllowLoopbackOverHTTP: the https requirement
// protects a client secret in flight, and a request to a loopback address is
// never in flight. A dev identity provider beside the process has no
// certificate to present, and refusing it would make the only local OAuth
// deployment impossible — while plain http to anywhere else stays refused.
//
// The carve-out is scoped to a non-production deployment, which is the only
// place its premise holds. Under Lambda nothing runs beside the function and
// loopback is where the runtime API listens, so a production document pointing
// tokenUrl at 127.0.0.1 is a client secret POSTed to the execution
// environment's own control plane — the last subtest pins that it is refused.
func TestGenericProviderEndpointsAllowLoopbackOverHTTP(t *testing.T) {
	env := baseEnv()
	env["AWESOME_AUTH_OAUTH_ACME_CLIENT_SECRET"] = "acme-client-secret"

	provider := func(doc Document, endpointBase string) {
		set(doc, "email.siteUrls", []any{"https://app.example.com"})
		set(doc, "stores.enable.linkedAccounts", true)
		set(doc, "stores.enable.pendingLinks", true) // the default onEmailMatch, conflict, stashes
		set(doc, "oauth.providers.acme.clientId", "acme-client")
		set(doc, "oauth.providers.acme.callbackUrl", "https://auth.example.com/auth/oauth/acme/callback")
		set(doc, "oauth.providers.acme.authorizationUrl", endpointBase+"/authorize")
		set(doc, "oauth.providers.acme.tokenUrl", endpointBase+"/token")
		set(doc, "oauth.providers.acme.userInfoUrl", endpointBase+"/userinfo")
	}

	for _, base := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"} {
		t.Run(base, func(t *testing.T) {
			doc := baseDoc()
			// deployment.environment defaults to production, and the carve-out
			// does not apply there: a local identity provider is a development
			// arrangement, so the document says so.
			set(doc, "deployment.environment", "development")
			provider(doc, base)
			if _, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)}); err != nil {
				t.Fatalf("a loopback provider endpoint must load outside production:\n%v", err)
			}
		})
	}

	t.Run("http elsewhere is still refused", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "deployment.environment", "development")
		provider(doc, "http://idp.example.com")

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, "", "oauth.providers.acme.tokenUrl")
		if !strings.Contains(d.Problem, "https") {
			t.Errorf("the diagnostic does not say what is wrong with the scheme:\n%s", d.Problem)
		}
	})

	t.Run("loopback in production is refused", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "deployment.environment", "production")
		provider(doc, "http://127.0.0.1:8080")

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, "", "oauth.providers.acme.tokenUrl")
		if !strings.Contains(d.Problem, "https") {
			t.Errorf("the diagnostic does not say what is wrong with the scheme:\n%s", d.Problem)
		}
	})
}

func TestAllRulesAreReportedTogether(t *testing.T) {
	doc := baseDoc()
	set(doc, "security.csrf.enabled", false)
	set(doc, "cookies.sameSite", "none")
	set(doc, "stores.driver", "memory")

	_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
	ve := validationError(t, err)
	for _, rule := range []string{RuleCSRFDisabled, RuleSameSiteNone, RuleMemoryStore} {
		if !ve.HasRule(rule) {
			t.Errorf("expected %s among the reported problems, got:\n%v", rule, ve)
		}
	}
}

// TestRS4KeySourceIsExactlyOne covers the half RS-4 grew when the KMS signer
// landed: a PEM and a KMS key together are refused everywhere, and either one
// alone satisfies the rule in production.
//
// Refused everywhere, not just in production, because the failure is not "no key
// material" but "two, and no rule for which signs": the kid written into a token,
// the key published in the JWKS document and the key that actually signed could
// then disagree, and the symptom would be a relying party rejecting tokens that
// are perfectly valid.
func TestRS4KeySourceIsExactlyOne(t *testing.T) {
	const pem = "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"

	t.Run("both sources set is refused in development too", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "deployment.environment", "development")
		set(doc, "idProvider.enabled", true)
		set(doc, "idProvider.kmsKeyId", "alias/awesome-auth-idp")
		env := baseEnv()
		env["AWESOME_AUTH_IDP_PRIVATE_KEY"] = pem

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, RuleIDProviderKeys, "idProvider.kmsKeyId")
		if !strings.Contains(d.Problem, "which of the two signs") {
			t.Errorf("the diagnostic does not say what is ambiguous:\n%s", d.Problem)
		}
	})

	for _, tc := range []struct {
		name   string
		mutate func(Document)
		env    func(map[string]string)
	}{
		{"a KMS key satisfies it", func(doc Document) {
			set(doc, "idProvider.kmsKeyId", "arn:aws:kms:eu-west-1:000000000000:key/11111111-2222-3333-4444-555555555555")
		}, nil},
		{"a PEM satisfies it", func(doc Document) {
			set(doc, "idProvider.enabled", true)
		}, func(env map[string]string) { env["AWESOME_AUTH_IDP_PRIVATE_KEY"] = pem }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "deployment.environment", "production")
			tc.mutate(doc)
			env := baseEnv()
			if tc.env != nil {
				tc.env(env)
			}

			_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
			requireNoRule(t, err, RuleIDProviderKeys)
		})
	}

	// And the development fallback stays legal: the core generates an ephemeral
	// key and cmd/auth warns about it, which is the right posture for a test
	// stack and is refused in production by the case in TestRefuseToStartRules.
	t.Run("no key material in development still loads", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "deployment.environment", "development")
		set(doc, "idProvider.enabled", true)

		if _, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())}); err != nil {
			t.Fatalf("development may fall back to an ephemeral key:\n%v", err)
		}
	})
}

// TestIDProviderClientsAreValidated pins the client mistakes that are silent
// otherwise: no secret (the token endpoint would accept an empty one), no
// redirect URI (every authorization request is refused), a duplicate id (the
// registry is a map and the last entry wins), and the two spellings of one
// problem the duplicate check cannot see — ids that differ only in characters
// the secret's environment variable cannot keep apart, so one relying party's
// secret would authenticate another.
func TestIDProviderClientsAreValidated(t *testing.T) {
	client := func(fields map[string]any) []any { return []any{fields} }

	t.Run("a client with no secret", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", client(map[string]any{
			"clientId":     "console",
			"redirectUris": []any{"https://console.example.com/cb"},
		}))

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
		d := requireRule(t, err, "", "idProvider.clients.console.clientSecret")
		if !strings.Contains(d.Remedy, "AWESOME_AUTH_IDP_CLIENT_CONSOLE_SECRET") {
			t.Errorf("the remedy does not name the variable that supplies the secret:\n%s", d.Remedy)
		}
	})

	t.Run("a client with no redirect URIs", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", client(map[string]any{"clientId": "console"}))
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_CONSOLE_SECRET"] = "console-secret"

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		requireRule(t, err, "", "idProvider.clients[0].redirectUris")
	})

	t.Run("a duplicate client id", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", []any{
			map[string]any{"clientId": "console", "redirectUris": []any{"https://a.example.com/cb"}},
			map[string]any{"clientId": "console", "redirectUris": []any{"https://b.example.com/cb"}},
		})
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_CONSOLE_SECRET"] = "console-secret"

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		requireRule(t, err, "", "idProvider.clients[1].clientId")
	})

	// "my-app", "my.app" and "my_app" are three distinct registry entries that
	// all derive AWESOME_AUTH_IDP_CLIENT_MY_APP_SECRET. The first pair is closed
	// by constraining the id, the second by comparing the derived names.
	t.Run("a client id outside the alphabet the secret's variable can express", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", client(map[string]any{
			"clientId":     "my.app",
			"redirectUris": []any{"https://a.example.com/cb"},
		}))
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_MY_APP_SECRET"] = "one-secret"

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, "", "idProvider.clients[0].clientId")
		if !strings.Contains(d.Problem, "AWESOME_AUTH_IDP_CLIENT_<ID>_SECRET") {
			t.Errorf("the diagnostic does not say which variable the id has to spell:\n%s", d.Problem)
		}
	})

	t.Run("two client ids that derive one environment variable", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", []any{
			map[string]any{"clientId": "my-app", "redirectUris": []any{"https://a.example.com/cb"}},
			map[string]any{"clientId": "my_app", "redirectUris": []any{"https://b.example.com/cb"}},
		})
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_MY_APP_SECRET"] = "one-secret"

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, "", "idProvider.clients[1].clientId")
		if !strings.Contains(d.Problem, "AWESOME_AUTH_IDP_CLIENT_MY_APP_SECRET") {
			t.Errorf("the diagnostic does not name the variable the two share:\n%s", d.Problem)
		}
		if !strings.Contains(d.Problem, "idProvider.clients[0]") {
			t.Errorf("the diagnostic does not name the other client:\n%s", d.Problem)
		}
	})

	t.Run("a plain http redirect URI off the loopback", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", client(map[string]any{
			"clientId":     "console",
			"redirectUris": []any{"http://console.example.com/cb"},
		}))
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_CONSOLE_SECRET"] = "console-secret"

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
		d := requireRule(t, err, "", "idProvider.clients[0].redirectUris[0]")
		if !strings.Contains(d.Problem, "query string") {
			t.Errorf("the diagnostic does not say what travels in the URL:\n%s", d.Problem)
		}
	})

	t.Run("a loopback http redirect URI is accepted", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.clients", client(map[string]any{
			"clientId":     "native-app",
			"redirectUris": []any{"http://127.0.0.1:8765/callback", "https://app.example.com/cb"},
		}))
		env := baseEnv()
		env["AWESOME_AUTH_IDP_CLIENT_NATIVE_APP_SECRET"] = "native-secret"

		if _, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)}); err != nil {
			t.Fatalf("RFC 8252 loopback redirects must load:\n%v", err)
		}
	})
}

// TestKMSPreviousKeyIDsAreValidated: a retired key listed twice, or equal to the
// primary, would publish one key under one kid twice in the JWKS document, and a
// retired list with no primary key has nothing to be published alongside.
func TestKMSPreviousKeyIDsAreValidated(t *testing.T) {
	t.Run("a retired key that repeats the primary", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.kmsKeyId", "alias/idp")
		set(doc, "idProvider.kmsPreviousKeyIds", []any{"alias/idp"})

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
		requireRule(t, err, "", "idProvider.kmsPreviousKeyIds[0]")
	})

	t.Run("retired keys with no primary", func(t *testing.T) {
		doc := baseDoc()
		set(doc, "idProvider.enabled", true)
		set(doc, "idProvider.kmsPreviousKeyIds", []any{"alias/old"})

		_, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv())})
		requireRule(t, err, "", "idProvider.kmsPreviousKeyIds")
	})
}

// TestSessionPostureWithCrossSiteCookiesWarns: tools.auth: session together
// with cookies.sameSite: none is a working configuration — the product's
// session guard performs the reference's double-submit for a cookie caller on
// the tools mount — so it loads, and it warns, because a front end on another
// site cannot read the csrf-token cookie and has to call the tools routes with
// the bearer token instead (collectWarnings).
func TestSessionPostureWithCrossSiteCookiesWarns(t *testing.T) {
	cases := []struct {
		name, posture, sameSite string
		want                    bool
	}{
		{"session with sameSite none", "session", "none", true},
		{"session with sameSite lax", "session", "lax", false},
		{"apiKey with sameSite none", "apiKey", "none", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "tools.enabled", true)
			set(doc, "tools.auth", tc.posture)
			set(doc, "tools.inboundWebhooks.enabled", false)
			set(doc, "stores.enable.telemetry", true)
			set(doc, "stores.enable.webhooks", true)
			set(doc, "stores.enable.apiKeys", true)
			set(doc, "cookies.sameSite", tc.sameSite)
			set(doc, "cookies.secure", true)
			cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv()), AllowUnimplemented: true})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			var got *Diagnostic
			for i, w := range cfg.Warnings() {
				if w.Path == "tools.auth" && strings.Contains(w.Problem, "cookies.sameSite") {
					got = &cfg.Warnings()[i]
				}
			}
			if tc.want && got == nil {
				t.Fatalf("no cross-site warning on tools.auth; got %v", cfg.Warnings())
			}
			if !tc.want && got != nil {
				t.Fatalf("tools.auth %q with sameSite %q warned: %s", tc.posture, tc.sameSite, got.Error())
			}
			if got != nil && !strings.Contains(got.Remedy, "bearer") {
				t.Errorf("the remedy does not name the bearer token: %s", got.Remedy)
			}
		})
	}
}

// TestAdminPostureBehindAnOpenConsoleWarns: tools.auth: admin puts the tools
// routes behind the console's guard, and under admin.accessPolicy: open that
// guard reads no credential, so the pair is the unguarded posture written as a
// guard. It loads, as `none` does, and warns on tools.auth as `none` does
// (collectWarnings); a console with a real decision does not.
func TestAdminPostureBehindAnOpenConsoleWarns(t *testing.T) {
	cases := []struct {
		policy string
		want   bool
	}{
		{AdminAccessPolicyOpen, true},
		{AdminAccessPolicyIsAdmin, false},
	}
	for _, tc := range cases {
		t.Run(tc.policy, func(t *testing.T) {
			doc := baseDoc()
			set(doc, "tools.enabled", true)
			set(doc, "tools.auth", "admin")
			set(doc, "tools.inboundWebhooks.enabled", false)
			set(doc, "stores.enable.telemetry", true)
			set(doc, "stores.enable.webhooks", true)
			set(doc, "admin.enabled", true)
			set(doc, "admin.accessPolicy", tc.policy)
			cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(baseEnv()), AllowUnimplemented: true})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			var got *Diagnostic
			for i, w := range cfg.Warnings() {
				if w.Path == "tools.auth" && strings.Contains(w.Problem, "unauthenticated") {
					got = &cfg.Warnings()[i]
				}
			}
			if tc.want && got == nil {
				t.Fatalf("no unauthenticated-tools warning on tools.auth under an open console; got %v", cfg.Warnings())
			}
			if !tc.want && got != nil {
				t.Fatalf("tools.auth admin under %q warned: %s", tc.policy, got.Error())
			}
			if got != nil && (!strings.Contains(got.Problem, "tools.auth: none") || !strings.Contains(got.Remedy, "is-admin-flag")) {
				t.Errorf("the warning does not say it is the unguarded posture, or does not name a real decision: %s", got.Error())
			}
		})
	}
}

// TestTheDynamoDBDistributorLoads is RS-14's control since D9c: the event log
// on the DynamoDB driver is the one distributor this product implements, and a
// document naming it loads — through the environment as well, which is how the
// SAM template sets it beside the SSE function.
func TestTheDynamoDBDistributorLoads(t *testing.T) {
	doc := baseDoc()
	set(doc, "tools.enabled", true)
	set(doc, "tools.auth", "session")
	set(doc, "tools.inboundWebhooks.enabled", false)
	set(doc, "tools.sse.enabled", true)
	set(doc, "tools.telemetry.enabled", false)
	env := baseEnv()
	env["AWESOME_AUTH_TOOLS_SSE_DISTRIBUTOR_TYPE"] = "dynamodb"
	env["AWESOME_AUTH_TOOLS_SSE_POLL_INTERVAL_MS"] = "250"
	env["AWESOME_AUTH_TOOLS_SSE_EVENT_LOG_RETENTION_SECONDS"] = "3600"
	cfg, err := Load(t.Context(), Options{Document: doc, Getenv: getenvFrom(env)})
	if err != nil {
		t.Fatalf("the dynamodb distributor on the dynamodb driver must load:\n%v", err)
	}
	if got := cfg.Tools.SSE.Distributor.Type; got != DistributorDynamoDB {
		t.Errorf("tools.sse.distributor.type = %q, want %q", got, DistributorDynamoDB)
	}
	if cfg.Tools.SSE.PollIntervalMs != 250 || cfg.Tools.SSE.EventLogRetentionSeconds != 3600 {
		t.Errorf("poll %d / retention %d, want 250 / 3600 from the environment",
			cfg.Tools.SSE.PollIntervalMs, cfg.Tools.SSE.EventLogRetentionSeconds)
	}
}
