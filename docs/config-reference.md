# Configuration reference

What the deployed binary reads, in the order it reads it, and what every knob of
the `email` and `oauth` domains does once it is read.

This page is operator-facing. The schema's provenance — every default traced to
the line of `awesome-node-auth` that sets it, and the refuse-to-start rules —
is [`docs/spec/config-schema.md`](spec/config-schema.md); where the two differ,
the spec is the contract and this page is the deployment. Behaviour that
deliberately departs from the reference is registered in
[`docs/deviations.md`](deviations.md).

## 1. The two sources

Configuration comes from a JSON **document** and from `AWESOME_AUTH_*`
**environment variables**, layered at cold start in this order
(`internal/config/load.go`):

1. **Defaults** — `config.Defaults()`. A deployment that sets nothing still
   starts, in the product's safe posture: `deployment.environment: production`,
   CSRF on, secure cookies.
2. **The document**, over the defaults.
3. **The environment**, over the document. One variable per knob; the variable
   always wins, which is what lets a stack template override a baked document
   without rebuilding the artifact.
4. **Derived values** that depend on the layered result.
5. **Secrets**, resolved from their stores (§3). After both override layers,
   because a rule such as RS-1 needs the value's length and not its reference.
6. **Validation**: types, ranges and enums, then the §2 refuse-to-start rules,
   then the phase gate (§4). All three run to completion — an operator fixing a
   broken deploy gets the whole list, not the first line of it.

A failure at step 6 aborts the cold start. The Lambda service reports an init
failure the deployment can see, rather than a 500 per request that looks like an
outage.

### Where the document comes from

| Variable | Meaning |
|---|---|
| `AWESOME_AUTH_CONFIG_FILE` | path to a JSON document inside the artifact, normally `/var/task/awesome-auth.json` |
| `AWESOME_AUTH_CONFIG_JSON` | the JSON document inline |

Setting both refuses to start: picking one silently would make the deployment
depend on which variable a template happened to set last. Setting neither means
defaults plus the environment, which is how a minimal development stack runs.

Every document needs `"schemaVersion": 1` at its root. It is checked before
anything else is trusted, because a document written for another major version
may mean something different by the very keys this build is about to read.

### Environment variable conventions

- One variable per knob, named in the tables below and in the spec.
- A list knob takes a comma-separated value; entries are trimmed and empties
  dropped (`AWESOME_AUTH_EMAIL_SITE_URLS=https://a.example.com,https://b.example.com`).
- A boolean takes `true` or `false`.
- `stores.enable.<store>` is generated from the store list:
  `AWESOME_AUTH_STORES_ENABLE_TEMPLATES`, `..._LINKED_ACCOUNTS`, and so on.
- Some knobs are **file-only** by design, `email.templatesDir` among them: a
  directory baked into the artifact is not something an environment variable
  should be able to move. Those knobs have no variable and the tables say so
  with a dash.

## 2. What a cold start tells you

Three kinds of line, all JSON, all on the deployment's log group:

- `configuration warning` — the document loaded, and something in it deserves
  saying out loud (a production secret in a plain environment variable, for
  one).
- `configured knob is not wired to the auth core` — a knob inside a wired domain
  that the imported core cannot honour, reported with its path and a remedy
  (`unwiredKnobs`, `cmd/auth/app.go`). It is never silently ignored.
- `credential delivery wired`, `email flows wired` and `oauth wiring` — one line
  each an operator can read the whole delivery, email and federated-login
  posture off: which transport each seam uses, the canonical site URL, how many
  origins are allowlisted, what the templates directory seeded, and which
  providers, provisioning policy and linking stores the OAuth block came up
  with. Under `twoFactor.required` the delivery line carries
  `magicLinkAndSMSCode` — both seams withheld from the core (§7.1) — and its
  `smsTransport` never reads as a carrier.

## 3. Secrets

A secret-valued knob never holds a value in the document. It holds a reference:

```json
{
  "email": {
    "deliveryWebhook": {
      "secret": {"secretsManager": "awesome-auth/prod/delivery-webhook"}
    }
  }
}
```

The three forms, highest priority first:

| Form | Resolved from |
|---|---|
| `{"secretsManager": "<id-or-arn>[#<jsonKey>]"}` | Secrets Manager; `#<jsonKey>` selects one key of a JSON secret document |
| `{"ssmParameter": "<name>"}` | SSM Parameter Store, `SecureString` |
| `{"envVar": "<NAME>"}` | that environment variable — development only |

Without a document, the environment can name a store too: the knob's documented
variable with `_SECRETSMANAGER` or `_SSM_PARAMETER` appended carries a reference
rather than a value (`AWESOME_AUTH_EMAIL_DELIVERY_WEBHOOK_SECRET_SECRETSMANAGER`).
The bare variable carries the value itself and is development-grade: in
production it loads and warns, because a Lambda environment variable is visible
to anyone who can describe the function.

A plaintext secret written straight into the document refuses to start, with the
knob's dotted path.

### 3.1 The refresh token is signed with its own key

`security.jwt.refreshTokenSecret` signs and verifies every refresh token, as the
reference's `refreshTokenSecret` does (`token.service.ts:25-29`, `:154`), and
`security.jwt.accessTokenSecret` signs everything else: the access token, the
2FA step-up and enrolment tokens and the admin session. RS-1 requires both — at
least 32 characters each, and never equal — on every deployment that verifies
refresh tokens, which is every one but a resource server (§10): there no route
verifies one, so the refresh secret is neither checked nor handed to the core,
a short one does not stop the function starting, and the cold start reports it
on the `configured knob is not wired to the auth core` line. One predicate,
`config.VerifiesRefreshTokens`, decides both halves, so they cannot disagree.

**Upgrading to the release that wired this signs every session out once.**
Before it the imported core fell back to the access secret for refresh tokens
(the core deviation `refresh-secret-falls-back-to-secret`) and the refresh
secret signed nothing; the cold-start log said so on every start. Every refresh
token outstanding when the new release starts serving was signed with the
access secret, and is refused with `401`. Access tokens already handed out keep
working until they expire — 15 minutes by default — and each client then signs
in again. There is no switch to phase it in, because a core that also accepted
the access secret for refresh tokens would keep accepting exactly the tokens
the separation exists to refuse; and **rolling back is a second sign-out** the
other way, since the old release cannot verify a refresh token signed with the
refresh secret. Deploy it at a quiet hour, and say so to the people it signs
out.

What it buys afterwards: a component that holds the access secret to verify
sessions — an authorizer in front of another API, say — can no longer mint a
refresh token, and rotating the refresh secret alone ends every session at its
next refresh while the access tokens in flight run to their expiry. On the SAM
quickstart both keys are two members of one secret document;
`infra/sam/README.md`, *Rotating*, says what rotating one of them takes.

## 4. Domains this build does not act on yet

A domain the schema accepts but the binary does not wire is **refused at start**
(rule `PHASE`), never silently ignored: a document that configures it would
otherwise describe behaviour the deployment does not have. The live list is
`unwiredDomains()` in `internal/config/phases.go`.

The whole `email` domain now loads, and so does the whole `oauth` domain.
`email.siteUrls`, `email.templatesDir` and `email.deliveryWebhook` were the last
three of the former to leave that list; `oauth.providers` and
`oauth.provisioning` (§8) are the latest to go, secret prefix included — a
provider's `clientSecret` supplied through its documented environment variable
no longer trips the gate, because it is read.

So do `twoFactor`, `security.jwt.extraClaims` and `security.jwt.claimsWebhook`
(§6, §7). Nothing under `security.` is refused any more either.

`idProvider` and `resourceServer` left it too (§9 and §10). Configuring either is
now a deployment that behaves differently rather than one that refuses: the first
mounts the OIDC surface and publishes a JWKS document, the second unmounts the
credential surface and verifies another issuer's tokens.

`runtimeSettings` left the list before it (§11). Configuring it now seeds the
runtime-mutable layer instead of refusing the deployment, and
`runtimeSettings.require2fa` reaches a route: `POST <prefix>/2fa/disable` answers
`403` `2FA_REQUIRED` on it.

`docs` left it in the round before (§12). `docs.swagger` now decides whether the
imported adapter mounts `GET <prefix>/openapi.json` and `GET <prefix>/docs`, and
`auto` — the default — is resolved against `deployment.environment`, so an
unconfigured deployment answers 404 on both. `docs.basePath` reaches the core
unchanged and moves what the document describes, never where it is served.

`rateLimit` is the latest to go (§13), and it is the first domain to leave this
list whose behaviour has no counterpart upstream at all: the reference ships no
limiter, so there was nothing to inherit and every default is this product's.
Configuring the block now changes what a deployment does instead of refusing it —
and, because `rateLimit.enabled` defaults to `true`, so does configuring nothing.

`ui` is the latest to go (§15), and it is the first domain to leave this list
that adds a *surface* rather than changing one: with `ui.enabled` set, the
imported adapter mounts the reference's whole UI router at `<prefix>/ui` — the
config document, the server-rendered pages and the vendored assets — and the
same flag re-points every emailed link at a hosted page. It is also the first
whose surface reads the settings store on every request rather than once at cold
start; §15.1 says what that costs and what a store failure looks like from
outside.

`admin` left the list (§16), secret prefix included, and it was the first
whose surface is mounted *beside* the api prefix rather than under it: with
`admin.enabled` set, the imported adapter mounts the core's console at
`admin.basePath`. `admin.bootstrapSecret` and `admin.rootUser.passwordHash`
supplied through their documented variables no longer trip the gate, because
they are read. What refuses an admin block now is the block's own rules, which
the gate used to pre-empt: RS-6 for a console enabled with neither a policy nor
a bootstrap secret, or with a bootstrap secret too short to be one; RS-17 for
`first-user` on every driver, and RS-10 for it on a driver that cannot list
users at all; RS-18 for a session console beside `cookies.sameSite: none`;
RS-20 for a root user, a bootstrap secret or the `open` policy beside
`twoFactor.required`; and
the `stores.enable.rbac` requirement behind `rbac:<role>` and
`permission:<perm>`. Two of its knobs are reported rather than honoured (§16.8),
which is the other mechanism and not this one.

`tools` left the list (§17), and it was the second domain to leave this
list that adds a surface: with `tools.enabled` set, the composition root builds
the event bus the auth core publishes on and the `AuthTools` facade over the
telemetry, webhook and API-key stores, and the imported adapter mounts track,
notify, the telemetry query and the router's own documentation pair beside the
api prefix, behind the posture `tools.auth` names. It leaves two of its knobs
*refused by rule* rather than by phase — a distributor (RS-14) and inbound
webhooks without a named script runner (RS-15) — and two *reported* rather
than honoured — the stream and the SSE manager — because the transports that
carry them are D9b and D9c's; D9d's script runner is wired (§17.5). §17 says
which is which and why.

**Every domain the schema accepts is wired now, and the phase gate is empty.**

`stores.migration` (§13) never appeared on that list and never will: it is new in
this release and is wired by the same change that declared it, so there was never
a build that validated it and did nothing.

`email.templatesDir` needs a template store and `runtimeSettings` needs a
settings store, and both drivers now back both: the DynamoDB store keeps mail
templates and UI translations on its `TEMPLATES` partition and the settings on
its `SETTINGS` one, the memory driver holds both per execution environment (§5.3,
§11). A driver that backs neither is still refused by `checkStoreSupport` at cold
start, by name — a store gap rather than a phase gap.


### 4.1 All six optional `stores.enable.*` flags are real switches now

`stores.enable.metadata`, `.rbac`, `.tenants`, `.apiKeys`, `.webhooks` and
`.telemetry` are all accepted on both drivers.

The admin surface handed five of them over (§16): the `admin` slot of the
composition root hands the flagged store to the core by name
(`auth.WithMetadataProvider`, `WithRBACProvider`, `WithTenantProvider`,
`WithAPIKeyStore`, `WithWebhookStore`), and the console's tab for it is drawn —
`GET <admin>/api/ping` reports `roles`, `tenants`, `metadata`, `apiKeys` and
`webhooks` true exactly when the flag is (§16.4). One of them reaches an auth
route too: with `stores.enable.metadata` on, the profile `GET <prefix>/me`
renders carries the user's metadata, which is the reference's own behaviour with
a metadata store passed. The flags default to **off**, so a document that says
nothing draws no extra tab and reads no extra store.

The tools block (§17) handed over `.telemetry`, `.webhooks` and `.apiKeys`:
the telemetry store is what `track` and the bridge write and `GET <tools>/telemetry`
reads, the webhook store is what every event is matched against for outgoing
delivery, and the API-key store is what `tools.auth: apiKey` verifies against.
Both drivers back all six — the memory driver per execution environment, as
it backs everything.

The three admin listers and the two profile flag writers need no flag at all
and have none: `AdminUserStore`, `SessionLister`, `RoleLister`,
`UserAdminFlagStore` and `UserTwoFactorPolicyStore` are found by type-asserting
the user, session and RBAC stores the core was already given, so they are live
wherever those are. The two writers arrived with the admin surface, because it
is the first block with a route that writes either flag (§16.2).

## 5. `email.*`, knob by knob

| Path | Type | Default | Env var |
|---|---|---|---|
| `email.siteUrls` | string[] | none; `deployment.publicUrl` stands in | `AWESOME_AUTH_EMAIL_SITE_URLS` |
| `email.mailer.endpoint` | string | none | `AWESOME_AUTH_MAILER_ENDPOINT` |
| `email.mailer.apiKey` | secret | none | `AWESOME_AUTH_MAILER_API_KEY` |
| `email.mailer.from` | string | none | `AWESOME_AUTH_MAILER_FROM` |
| `email.mailer.fromName` | string | none | `AWESOME_AUTH_MAILER_FROM_NAME` |
| `email.mailer.provider` | string | none | `AWESOME_AUTH_MAILER_PROVIDER` |
| `email.mailer.defaultLang` | `en`\|`it` | `en` | `AWESOME_AUTH_MAILER_DEFAULT_LANG` |
| `email.verification.mode` | `none`\|`lazy`\|`strict` | `none` | `AWESOME_AUTH_EMAIL_VERIFICATION_MODE` |
| `email.templatesDir` | string (directory) | none | — (file-only) |
| `email.deliveryWebhook.url` | string (https) | none | `AWESOME_AUTH_EMAIL_DELIVERY_WEBHOOK_URL` |
| `email.deliveryWebhook.timeoutMs` | integer 1–10000 | `5000` | `AWESOME_AUTH_EMAIL_DELIVERY_WEBHOOK_TIMEOUT_MS` |
| `email.deliveryWebhook.secret` | secret | none; **required** with a url | `AWESOME_AUTH_EMAIL_DELIVERY_WEBHOOK_SECRET` |
| `email.languages` | string[] (language tags) | none: `emailLang` passes through as sent | `AWESOME_AUTH_EMAIL_LANGUAGES` (comma separated) |

### 5.0 `email.verification.mode` — when a self-registered address counts as verified

Passed to the core (`WithEmailVerificationMode`); until the pin after
`v0.18.0` it was loaded, reported as unwired, and every deployment ran `none`.

| Mode | `POST /register` | `POST /login` before the link is used | address verified |
|---|---|---|---|
| `none` (default) | `201`; nothing mailed | signs in | at once |
| `lazy` | `201`; the verification link is mailed | signs in | when `GET /verify-email` consumes the link |
| `strict` | `201`, never a session; the verification link is mailed | `403 {"code":"EMAIL_NOT_VERIFIED"}` | when `GET /verify-email` consumes the link |

The mail at registration is the core's `register-sends-verification-email`,
which this product turns on under `lazy` and `strict`: `/send-verification-email`
needs a session, and under `strict` an unverified account has none. It goes
through `email.deliveryWebhook` (kind `email-verification`) or `email.mailer`;
with neither configured nothing is sent and `unwiredKnobs` reports the mode at
cold start. A send that fails is logged and the registration still answers
`201`. Under `lazy` a signed-in account asks for a new link with
`POST /send-verification-email`; under `strict` an account whose link expired or
never arrived signs in by magic link (where it is enabled), which verifies the
address. Any address that is not verified goes through the claim step of account
linking (`link-claims-an-unverified-account`).

### 5.1 `email.siteUrls` — where an emailed link points

Two things at once, and they are the reference's two
(`src/router/auth.router.ts:202-246`):

- **The canonical site.** The first entry is the base every emailed link is
  built on: `<siteUrl><apiPrefix><route>?token=…`. With no entry at all the
  canonical site is `deployment.publicUrl` — a product addition, because a
  relative link is dead in a mailbox and this deployment always knows the origin
  it is reached at.
- **The allowlist.** Every entry, followed by every `http.cors.origins` entry,
  deduplicated with the first occurrence's position kept. A request's `Origin`
  (else its `Referer`) is matched against that list exactly; a match becomes the
  base of the link in *that* mail, and anything else falls back to the canonical
  site.

That fallback is the security property. A password-reset link is a credential:
if any `Origin` a caller cared to send steered where the link points, anyone
could have a victim's reset link built against a host they control.

The same two values are what OAuth redirects resolve against, so an emailed link
and an OAuth redirect can never disagree about a request's origin.

```json
{"email": {"siteUrls": ["https://app.example.com", "https://admin.example.com"]},
 "http": {"cors": {"origins": ["https://console.example.com"]}}}
```

Canonical site `https://app.example.com`; a request from any of the three gets
its links built on its own origin.

### 5.2 `email.mailer.*` — the mail transport

`email.mailer.from` is the switch: a `from` address means mail delivery is
wanted, and the four mail seams go through Amazon SES. The schema also requires
`email.mailer.endpoint`, which describes the reference's HTTP gateway; SES is
reached through the AWS API and authorised by the execution role, so the
endpoint and `apiKey` address and authenticate nothing here. Both are reported
at cold start as knobs this build cannot honour rather than quietly dropped.

`email.mailer.defaultLang` is the default only: a request that carries an
`emailLang` body field of `en` or `it` renders in that language instead.

**Under `twoFactor.required` the mailer carries three seams, not four.** The
magic link is not handed to the core, because the emailed link would stand in
for the TOTP code as the second step, and the mailbox also receives the reset
link (§7.1); `POST <prefix>/magic-link/*` answer `403 2FA_REQUIRED`. The reset,
verification and email-change mails, and the email-changed notice, go out as
ever. The same holds for SNS, whose one credential seam — the texted code — is
withheld, and for the delivery webhook below. The loader says so in a warning.

### 5.3 `email.templatesDir` — shipped templates

A directory of JSON files baked into the artifact, read once at cold start and
written into the template store. It requires `stores.enable.templates`: a
directory that seeds a store nobody enabled would be read and discarded, which
the loader treats as a misconfiguration rather than a no-op.

> **Both drivers back this.** On `dynamodb` the templates live on the table's
> `TEMPLATES` partition, so a template seeded from the artifact outlives the
> execution environment and an edit made through the store survives the next
> redeploy — which is the whole point of seeding absent ids only. On `memory`
> each execution environment holds its own copy and loses it on every cold
> start, which is what the development driver is for (§1.17). A driver that
> backs no template store is refused at cold start by name, so nothing is
> silently ignored.

Layout — one file per template at the top level, nothing recursive:

| File | Contents |
|---|---|
| `<id>.json` | a mail template: `{"baseHtml": …, "baseText": …, "translations": {…}}` |
| `<page>.ui.json` | one UI page's translations: `{"translations": {"<lang>": {"<key>": …}}}` |

Anything that is not a `.json` file is ignored, so a README can sit beside them.
The ids the mail routes render are the reference's six: `password-reset`,
`magic-link`, `welcome`, `verify-email`, `email-changed`, `invitation`. A
template stored under any other id is seeded and then rendered by nothing, which
the cold-start log says.

Inside a stored body, `{{T.key}}` is looked up in the translations for the
rendering language and `{{key}}` in the data the route supplies (`link`,
`token`, `newEmail`, …). `translations.<lang>.subject` is the subject.

Two rules, both of which fail the deployment rather than ship something inert:

- `baseHtml` and `baseText` must both be non-empty, or the core keeps rendering
  its built-in template and the seed does nothing.
- an `id` or `page` field, when present, must agree with the file name.

**The store wins.** A file whose id the store already holds is skipped, on this
and on every later cold start, so a template edited at runtime survives the next
redeploy. That precedence is the registered deviation
`templates-dir-only-seeds-absent-ids`.

A directory that is missing or unreadable **refuses to start in production** —
the artifact is supposed to contain what the document names — and **warns in
development**, where a stack may come up and render the built-ins.

The template store itself has to exist on the selected driver, and today exactly
one does — see the note above. With `stores.enable.templates` on and a driver
whose store does not provide one, the cold start refuses and names the driver,
rather than advertising admin routes whose every write goes nowhere:

```json
{"level":"ERROR","msg":"cold start failed, refusing to serve",
 "error":"config: refusing to start: 1 problem(s) in stores.enable\nstores.enable.templates is on but the dynamodb driver does not implement that store, so the feature would return NOT_IMPLEMENTED on the wire -- turn it off until the driver grows it"}
```

### 5.4 `email.deliveryWebhook.*` — delivering credentials yourself

Set `email.deliveryWebhook.url` and it becomes **the** sender for all five
credential seams: magic link, password reset, email verification, email change
and SMS code. With `invitations.enabled` it also takes a sixth, the staff
invitation (§21.2). Each one is POSTed to that receiver and nothing goes through
SES or SNS for those routes, even when the mailer and sms blocks are also
configured. It is what a deployment whose transport is neither mail nor SMS — or
is not reachable from a Lambda — wires, and it replaces the reference's
in-process send-callback functions, which a configuration document cannot
express. Under `twoFactor.required` it is handed three of the five: the magic
link and the SMS code are not sender seams there (§7.1, §5.2). The invitation is
not withheld under the policy.

The request:

```
POST <url>
Content-Type:        application/json
X-Webhook-Event:     delivery.<kind>
X-Webhook-Delivery:  <a fresh UUID per request>
X-Webhook-Timestamp: <ISO 8601 UTC, milliseconds>
X-Webhook-Signature: sha256=<hex HMAC-SHA256 of the exact body>

{"kind": "<kind>", "delivery": { … }}
```

`<kind>` is one of `magic-link`, `password-reset`, `email-verification`,
`email-change`, `sms-code`, and `invitation` with `invitations.enabled`.
`delivery` carries the recipient, the token or code, its expiry, and `linkBase`
— the base this request resolved (§5.1), which the receiver should build the
link on. §21.2 lists the invitation's body field by field. On the mail kinds,
`lang` is the request's `emailLang` when the caller sent one. Otherwise it is
left out and the receiver picks the language: `email.mailer.defaultLang` belongs
to the mailer and is not applied to webhook deliveries. Any 2xx is a delivery;
anything else, a transport failure or the timeout is an error, which each route
handles under its existing contract (`/forgot-password` still answers 200
whatever happens; an invitation answers `502` and is undone, §21.2).

**`email.deliveryWebhook.secret` is required when the url is set.** The body of
every request is a credential, so a receiver that cannot verify
`X-Webhook-Signature` cannot tell a replayed or forged delivery from a real one
— it would mint sessions for whoever posts to it. A url without a secret is
refused; a secret without a url is refused as the dead configuration it is, and
when the secret arrives through its plain environment variable with no url to
switch it on, the cold-start log reports it. The secret is never sent, only
proof of it.

`email.deliveryWebhook.timeoutMs` bounds one request, connect to last byte. The
route that minted the credential is waiting on the answer inside a Lambda
invocation, so this is what keeps a slow receiver from turning every password
reset into a function timeout. It is capped at 10000, the same ceiling
`security.jwt.claimsWebhook.timeoutMs` has and for the same reason: a deadline
longer than the invocation bounds nothing, because the function times out first
and the route then answers nothing at all rather than the 500 the deadline
exists to produce.

Two mails stay with the mailer, and are sent only when one is configured: the
notice `POST /change-email/confirm` sends to the address an account just moved
away from, and the OAuth account-linking mail of `POST /link-request`. The
reason is the seam, not the payload: `auth.DeliveryWebhook` posts the five
credential kinds above and has no method for either of these. The notice indeed
carries nothing worth signing — the link-token mail does, a single-use account
link token, and it still goes out by mail, so a deployment that moved to a
webhook to keep credentials off SES should know this one did not move with it.

```json
{"email": {"deliveryWebhook": {
  "url": "https://hooks.example.com/auth-delivery",
  "timeoutMs": 2000,
  "secret": {"secretsManager": "awesome-auth/prod/delivery-webhook"}}}}
```

### 5.5 `email.languages` — the languages a request may ask a mail in

The core's `Config.EmailLangs` (`auth.WithEmailLangs`, `awesome-go-auth`
`v0.16.0`). The routes that send a mail — `/forgot-password`,
`/send-verification-email`, `/change-email/request`, `/magic-link/send`,
`/link-request`, the invitation, and the email-changed notice when a caller
asks a language for it — take an `emailLang` from the request and hand it to
the sender, which picks the template by it. The reference passes it
through as sent; so does this product while the list is empty, which is the
default and every earlier release's behaviour. A delivery webhook then relays
whatever a caller typed, up to the 16 KiB body the core accepts on those routes
(the core deviation `credential-route-bodies-are-bounded`).

Set, every mail reaches the sender with one of the listed entries or with none.
A request's value is matched without regard to case, then by its primary
subtag (`IT`, `it-IT` and `it_IT` all select `it`); an unlisted language, a
value that is not a language tag and one longer than 35 characters are
dropped, and the sender uses its own default — `email.mailer.defaultLang` for
the mailer, the receiver's for the delivery webhook. No request is refused for
its language. List every language your templates are keyed by: the
`translations` of the templates seeded from `email.templatesDir` (§5.3) or
edited in the template store, and on the delivery webhook whatever its receiver
renders. A language your templates carry that the list leaves out is reduced to
the sender's default as soon as the list is set. With only the built-in `it`
and `en` templates, which fall back to their default for anything else,
`["it", "en"]` loses nothing. The entry reaches the sender exactly as written
here, so list it in the spelling your templates are keyed by.

```json
{"email": {"languages": ["it", "en"]}}
```

`AWESOME_AUTH_EMAIL_LANGUAGES=it,en` is the same list. Each entry must have the
shape of a language tag — one or more subtags of letters and digits separated
by `-` or `_`, the first of two to eight letters, each at most eight
characters, 35 in all — which is the core's own rule: the core refuses to start
on any other entry, so the loader refuses it first and names its index
(`email.languages[1]`). Surrounding spaces are trimmed. The shape is checked,
not the registry. A resource server keeps the key: `/link-request` stays
mounted there and its mail carries the language.

## 6. `security.jwt.extraClaims` and `security.jwt.claimsWebhook` — what a token carries

| Path | Type | Default | Env var |
|---|---|---|---|
| `security.jwt.extraClaims` | map of `{fromUserField}` \| `{const}` | none | — (file-only) |
| `security.jwt.claimsWebhook.url` | string (https) | none | `AWESOME_AUTH_JWT_CLAIMS_WEBHOOK_URL` |
| `security.jwt.claimsWebhook.timeoutMs` | integer 1–10000 | `2000` | `AWESOME_AUTH_JWT_CLAIMS_WEBHOOK_TIMEOUT_MS` |
| `security.jwt.claimsWebhook.secret` | secret | none; **required** with a url | `AWESOME_AUTH_JWT_CLAIMS_WEBHOOK_SECRET` |

Every token this deployment mints carries six base claims — `sub`, `email`,
`role`, `loginProvider`, `isEmailVerified`, `isTotpEnabled` — and seven session
claims: `sid`, `tid`, `jti`, `typ`, `iss`, `iat`, `exp` — plus the session's
authentication context, `amr`, `auth_time` and, once the session has presented a
second factor, `mfa_at`. These two knobs add to that set. They replace the reference's `buildTokenPayload(user)` callback, which
is in-process code a configuration document cannot carry: the table covers
"copy a field" and "write a constant", the webhook covers everything that has to
be computed.

### 6.1 `security.jwt.extraClaims` — the mapping table

A map from claim name to exactly one of two forms:

```json
{"security": {"jwt": {"extraClaims": {
  "tenant":  {"fromUserField": "tenantId"},
  "plan":    {"const": "enterprise"},
  "seats":   {"const": 25}
}}}}
```

It is file-only: a map of objects has no sensible environment form, so it
arrives in the configuration document (`AWESOME_AUTH_CONFIG_FILE`).

`fromUserField` reads one field of the user, spelled as `GET /me` spells it:
`id`, `email`, `role`, `tenantId`, `firstName`, `lastName`, `phoneNumber`,
`isEmailVerified`, `isTotpEnabled`, `loginProvider`. Anything else is refused at
start with the claim's dotted path. The credential columns are deliberately not
on that list, and neither are the enriched collections — a mint sees the stored
row, and a collection is not a claim value.

A mapped claim is emitted on every token with whatever the field holds: an empty
`firstName` becomes an empty-string claim, not an absent one. A mapping declares
that a claim exists, and a consumer must be able to tell "not configured" from
"empty". `const` lands verbatim, keeping its JSON type.

**Three classes of name are refused at start, each naming the knob to edit:**

| Refused | Why |
|---|---|
| the six base claims | the family's clients read them off every token; redefining one changes what every client in the family sees |
| the seven session claims | the library writes them *after* the merge, so the entry could never reach a token — a claim that is silently discarded on every mint is worse than one that does not exist |
| a `fromUserField` outside the list above | a mapping is configuration, and a typo in configuration must fail at startup rather than turn every login into a 500 |

### 6.2 `security.jwt.claimsWebhook.*` — claims that are computed

With a url set, every mint — login, refresh, the 2FA step-up token — and every
`GET /me` POSTs one request:

```
POST <url>
Content-Type:        application/json
X-Webhook-Event:     claims.build
X-Webhook-Delivery:  <a fresh UUID per request>
X-Webhook-Timestamp: <ISO 8601 UTC, milliseconds>
X-Webhook-Signature: sha256=<hex HMAC-SHA256 of the exact body>

{"user": { …the profile exactly as GET /me renders it… }}
```

and expects `200 {"claims": {…}}`. The claims object is merged last, so it wins
over the table on a shared name — the table says the same thing for everybody,
the receiver computed its answer for this user.

**A session is two tokens and the builder runs per token, so one login is two
requests.** A `GET /me` is one. An authenticated request to any other route is
**zero**: the middleware verifies the token and never runs the hook, because
what the hook computed is already inside the token the request carried.

**`security.jwt.claimsWebhook.secret` is required when the url is set.** The
request body is the user's profile and the answer decides what the token
authorises, so an unsigned receiver can neither tell this deployment's question
from anybody else's nor be told apart from a receiver that is not it. A url
without a secret is refused; a secret without a url is refused as the dead
configuration it is. The secret is never sent, only proof of it.

`timeoutMs` bounds one request, connect to last byte. A login is waiting on the
answer inside a Lambda invocation, so this is what turns a slow receiver into a
fast 500 rather than a function timeout. It must be between 1 and 10000: the
loader refuses anything above that ceiling however the value arrives, because a
deadline longer than the invocation bounds nothing — the function times out
first and the route answers nothing at all. The `ClaimsWebhookTimeoutMs` CFN
parameter carries the same `MaxValue`, and the loader enforces it for the two
routes CloudFormation cannot see: the environment variable set some other way,
and `timeoutMs` written into the configuration document.

**It fails closed (decision D-10), and the core already does it.** A non-2xx
answer, a transport failure, the timeout, a body over 64 KiB, a body that is not
JSON, a missing or non-object `claims` member: each aborts the mint, and login,
refresh and 2FA step-up answer `500 {"error":"Internal server error"}` — the
generic envelope, deliberately code-less, deliberately describing nothing. A
token minted without the claims the deployment configured would authorise less,
or more, than the deployment decided.

`GET /me` is the one deliberate exception: a builder failure there is logged and
leaves `customClaims` out of the body rather than failing the read. So a
receiver outage costs logins and refreshes and leaves the profile answering.

That log line names the receiver's **origin only**, never its path or query, and
so does the cold-start line and every refusal the loader writes about either
webhook url. A receiver behind a gateway that cannot verify an HMAC is commonly
given a capability token in its path instead; an outage must not then copy that
token into CloudWatch once per `/me` for as long as it lasts. The same holds for
`email.deliveryWebhook.url`, whose failures `POST /forgot-password` can only
report to the log.

**The receiver cannot retype a token or rebind its session.** `sid`, `tid`,
`jti`, `typ`, `iss`, `iat`, `exp`, `amr`, `auth_time` and `mfa_at` are written
after the merge and a returned value under those names is discarded — matched
without regard to case since core `v0.20.0`, so `Exp` or `MFA_AT` is discarded
too, and `security.jwt.extraClaims` refuses such a name at cold start. It *can* override the six base claims, as
the reference's callback can — so point this only at a receiver you own.

```json
{"security": {"jwt": {"claimsWebhook": {
  "url": "https://claims.example.com/token",
  "timeoutMs": 2000,
  "secret": {"secretsManager": "awesome-auth/prod/claims-webhook"}}}}}
```

## 7. `twoFactor.*` — the TOTP issuer, and the second-factor policy

| Path | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `twoFactor.appName` | string, non-empty | `awesome-node-auth` | `AWESOME_AUTH_2FA_APP_NAME` | `TotpIssuer` |
| `twoFactor.required` | boolean | `false` | `AWESOME_AUTH_2FA_REQUIRED` | `TwoFactorRequired` |
| `twoFactor.enrolOnLogin` | boolean | `false` | `AWESOME_AUTH_2FA_ENROL_ON_LOGIN` | `TwoFactorEnrolOnLogin` |
| `twoFactor.lockout.maxFailures` | integer ≥ 0 (`0` is off) | `10` | `AWESOME_AUTH_2FA_LOCKOUT_MAX_FAILURES` | — |
| `twoFactor.lockout.windowSeconds` | integer > 0 | `86400` | `AWESOME_AUTH_2FA_LOCKOUT_WINDOW_SECONDS` | — |
| `twoFactor.enrolmentTokenTtlMinutes` | integer, `0` or 1–30 | `0` (the core's five minutes) | `AWESOME_AUTH_2FA_ENROLMENT_TOKEN_TTL_MINUTES` | — |
| `twoFactor.changeMaxAgeMinutes` | integer, `0` or 1–60 | `0` (the core's ten minutes) | `AWESOME_AUTH_2FA_CHANGE_MAX_AGE_MINUTES` | — |

The SAM template sets the two policy variables only when their parameter is
`"true"`: the environment layer wins over the document, so a `"false"` written
there would silently override a `ConfigFile` that asks for the policy.

The name an authenticator app prints above the six digits. It is the issuer in
the `otpauth://` URI `POST /2fa/setup` returns, in both places the URI carries
one — the label prefix and the `issuer` parameter — and it is the only part of
TOTP a user ever reads. Set it to the product name they know; an empty value is
refused at start, because it produces a URI no app can label.

It is passed unconditionally, so the core's fallback to its own issuer never
applies and a deployment that configures nothing gets the reference's own
default. The `iss` claim is a different thing and is not this knob: it is not
configurable in this build, and it becomes one with the identity-provider block.

### 7.1 `twoFactor.required` — every session proves a TOTP code

The core's `Config.Require2FA`, enforced at login since `awesome-go-auth`
`v0.14.0`, with **TOTP as the only second factor**. With it on,
`POST <prefix>/login` opens no session on a password alone:

- An account with TOTP enrolled gets the reference's challenge,
  `200 {"requiresTwoFactor":true,"tempToken":…,"available2faMethods":["totp"]}`,
  and completes it at `POST <prefix>/2fa/verify` with a code. Nothing else is
  offered and nothing else completes it — not the emailed link, not the texted
  code, whatever transports are wired (see *A mailbox or a phone is not a second
  factor*, below).
- An account without TOTP gets the reference's
  `403 {"requires2FASetup":true,"tempToken":…,"code":"2FA_SETUP_REQUIRED"}` and no
  session — with a mail or SMS transport wired too, and with a phone number on
  file. Its `tempToken` completes nothing unless `twoFactor.enrolOnLogin` is
  on (§7.2); otherwise the account has to be enrolled out of band before it can
  sign in — by whatever provisions it, writing the factor through the store —
  because under the policy it can never get the session that `/2fa/setup` on
  the voluntary path needs. Pick one before turning the policy on: forced
  enrolment (trust on first use), or a provisioning tool that enrols.
- `POST <prefix>/2fa/disable` answers
  `403 {"error":"Cannot disable 2FA: required by system policy","code":"2FA_REQUIRED"}`
  to everyone, with or without a settings store.

**It is not `runtimeSettings.require2fa`** (§11). That key is the reference's
own: a seed for the settings store an administrator flips at run time, read by
`POST <prefix>/2fa/disable` and by nothing else — it never makes a login ask for
anything. `twoFactor.required` is the deployment's policy, has no reference
counterpart (the core's `config-require2fa-is-a-system-policy-term`), and is the
one to set for "every account signs in with two factors". Setting both is
harmless: the disable is refused on either.

**Every other way into a session is held to it too.** The core enforces the
policy at `POST <prefix>/login` and nowhere else, so this product closes the
rest, each door pinned by a test that presents a credential which opened a
session there before (`cmd/auth/secondfactor_test.go`):

| Door | Under `twoFactor.required` | Why this answer |
|---|---|---|
| `GET <prefix>/oauth/{provider}/callback` | **refused at start** (RS-20) while any `oauth.providers` entry is configured | before the core's account-linking hardening the callback completed with a session and no second-factor step (the retired `oauth-callback-skips-the-second-factor`). It now asks what `POST /login` asks (§8.4); RS-20 stays until lifting it is decided on its own (D-27) |
| `POST <prefix>/magic-link/send`, `/magic-link/verify`, `/sms/send`, `/sms/verify`, in **every mode** | `403 {"error":"Two-factor authentication required","code":"2FA_REQUIRED"}`, before anything is minted, sent or consumed — the **login mode** and the **step-up mode** (`mode: "2fa"` with the login's `tempToken`) alike | in login mode the emailed link or texted code alone is one factor; as the step-up it would make the mailbox or the phone the second, and the mailbox also receives the reset link. The core is not handed the two senders either, so its challenge never offers them (below) |
| `POST <prefix>/link-verify` with `loginAfterLinking` | the same `403`, before the link token is read; linking without it works as before | the core opens a session on the emailed link token alone, and `/link-request` mints one for any access token, mailed wherever its body says |
| `POST <admin>/login` | the router's `404`, as wherever the route is not mounted | it mints a 24-hour console token on a password alone (`admin-login-skips-the-second-factor`). The console admits the access token of a session from `POST <prefix>/login` and its factor — point `admin.loginPath` at the hosted login so a browser goes there — and machine access (§16.9), which is IAM and not a sign-in |
| `admin.rootUser`, `admin.bootstrapSecret` | **refused at start** (RS-20) while the console is mounted | their one door is `POST <admin>/login`; without an access policy the bootstrap secret is the console's whole guard, a shared password with no second factor. The first administrator is then flagged another way (§16.2) |
| `admin.accessPolicy: open` | **refused at start** (RS-20) while the console is mounted | the open console admits every request with no credential at all — the user listing, promote, API keys and webhook secrets included — so its power needs no factor, not even one. Set `is-admin-flag`, `rbac:<role>` or `permission:<perm>` |
| `POST <prefix>/authorize` (identity provider) | `401 invalid credentials` for every account; the loader warns | it signs in through the core's password login, which has no second-factor step there and refuses everyone under the policy: no authorization code is issued, so no OIDC sign-in can complete. Run the identity provider on a realm without the policy |

The passwordless refusals, the withheld senders, the `loginAfterLinking`
refusal and the console's `404` are the product deviation
`two-factor-required-refuses-one-factor-sign-ins`, written at start on the
`twoFactor.required: every session proves a TOTP code` line. Nothing else
changes: `POST <prefix>/register` opens no session under the policy (the core
opens one only when the login would), `POST <prefix>/reset-password` changes a
password and opens none, and forced enrolment opens one only on the TOTP factor
it has just bound (§7.2).

**It is not retroactive.** Switching the policy on stops new one-factor
sign-ins; it does not end the sessions already open, which go on refreshing
until they expire or are revoked — `POST <prefix>/refresh` continues a session
and asks nothing. Turn it on together with a sign-out of everyone: rotate the
refresh-token secret (§3.1) in the same deploy, so every outstanding refresh
token stops verifying and each client signs in again, through the factor, when
its access token expires. A console token `POST <admin>/login` minted before
the switch is signed with the access secret and the guard accepts it for its
24 hours whatever the policy, so if anyone entered the console that way, rotate
the access-token secret too — on the SAM quickstart both keys live in one
secret document and rotate together (`infra/sam/README.md`, *Rotating*).

**A mailbox or a phone is not a second factor.** Left to itself the core
offers the emailed link as the second step to every challenged account
wherever mail can be sent, and the texted code to every account with a number
on file wherever SMS can be (`advertised-2fa-methods-require-store-support`,
as the reference does) — and the mailbox that receives the link also receives
the password-reset link. Whoever controlled the mailbox alone could therefore
reset the password and answer the challenge with the emailed link: two steps,
one factor, and a TOTP-enrolled account opened without its code. Under the
policy neither counts:

- the magic-link and SMS-code senders are **not handed to the core**, whatever
  transport is wired — a mailer, SNS or the delivery webhook. The challenge
  lists `totp` alone; an account without TOTP is answered `2FA_SETUP_REQUIRED`
  (and enrols, under §7.2) instead of being challenged for a link or a code;
  and `GET <prefix>/ui/config` reports `features.magicLink` and `features.sms`
  false, so the hosted page offers neither;
- the four routes **answer `403 2FA_REQUIRED` in every mode**, the step-up
  included — which also refuses a link or a code minted before the policy was
  switched on;
- the transport **keeps everything else**: the password-reset,
  email-verification and email-change mails, and the email-changed notice. A
  reset changes the password and opens no session, so the next login still
  asks whoever reset it for TOTP — the challenge for an enrolled account,
  `2FA_SETUP_REQUIRED` for one without.

The loader warns when the policy meets a mailer, the delivery webhook or an SMS
transport, saying what is refused and what the transport still carries, and
the cold start's `credential delivery wired` line carries
`"magicLinkAndSMSCode":"withheld under twoFactor.required: …"`. A mailbox
still reaches a session two ways. Forced enrolment (§7.2): an account that has
not enrolled TOTP yet can have its password reset and its factor bound by
whoever reads its mail — trust on first use, which is why that knob is off by
default and warned about. And guessing: whoever resets the password of a
TOTP-enrolled account gets the login's challenge and may guess at its six-digit
code. The `rateLimit` budget of `/2fa/verify` is per challenge and every login
mints a new one, so it is `twoFactor.lockout` (§7.3) that bounds the guesses,
per account: by default 10 wrong codes a UTC day, about 310 a month, a chance
of about 1 in 1 000 a month against a code the core accepts at three time
steps. With `twoFactor.lockout.maxFailures: 0` nothing bounds them per account
and a sweep of the code takes hours.

### 7.2 `twoFactor.enrolOnLogin` — enrolling at the first login, and what that trusts

The core's `Config.EnrolOnLogin` (the core deviation
`forced-enrolment-opens-a-session`). An account that must present a second
factor and has none — under `twoFactor.required`, or under its own `require2FA`
flag — enrols one at login: the `tempToken` of its `2FA_SETUP_REQUIRED` answer is
an **enrolment token**, which `POST <prefix>/2fa/setup` and
`POST <prefix>/2fa/verify-setup` accept (in the body as `tempToken`, or as
`Authorization: Bearer`, which is how a reference client sends it) and every
other route refuses. `/2fa/setup` answers a secret the server derives from the
token; `verify-setup` with that secret and a live code stores the factor and
**opens the session** exactly as `POST <prefix>/2fa/verify` does — cookies, or
`accessToken`/`refreshToken` under `X-Auth-Strategy: bearer`. The token is bound
to the password that minted it, lives the temp-token TTL (five minutes) unless
`twoFactor.enrolmentTokenTtlMinutes` says otherwise (§7.4), and
dies the moment the account has a factor: a replay is
`401 INVALID_TEMP_TOKEN` (body form) or the access refusal (bearer form).

**It is trust on first use, which is why it is off by default.** Whoever holds an
unenrolled account's password — a leaked invitation or initial password, or the
password of an account whose factor an administrator has just reset — binds a
factor of their choosing and gets a full session, and the owner's next login is
a challenge they cannot answer. **With the reset mail wired** (a mailer or the
delivery webhook) the mailbox alone is enough: `POST <prefix>/forgot-password`
and `/reset-password` hand the password to whoever reads it, and forced
enrolment then binds their factor — the one way a mailbox opens a session
under `twoFactor.required` without guessing a TOTP code (§7.3), and only for
an account that has not enrolled yet. Turn it on where the first sign-in with the password is the
owner's by construction, and reset the password together with the factor; a
realm that hands out initial passwords it does not control, that can reset a
factor without resetting the password, or that cannot vouch for its users'
mailboxes before they enrol, enrols out of band and leaves it off. The loader
warns at every start while it is on, naming the mailbox when the reset mail is
wired.

It is not refused without `twoFactor.required`: an account whose own
`require2FA` flag is set is held to a factor too, and enrols the same way.

**The hosted UI does not walk this flow.** The core's own login page
(`ui/auth.html` at `v0.14.0`) answers a `2FA_SETUP_REQUIRED` login with "This
account must enrol a second factor before it can sign in" and stops, and the
reference's pages served under `<prefix>/ui` call `/2fa/setup` with the
browser's cookies and no enrolment token, which the route refuses. A realm that
turns `enrolOnLogin` on needs a client of its own that sends the `tempToken`
through `/2fa/setup` and `/2fa/verify-setup` — or enrols out of band and leaves
it off.

### 7.3 `twoFactor.lockout` — failed second-factor checks, counted per account

`rateLimit` counts per subject, and the subject of `POST <prefix>/2fa/verify` is
the challenge it carries (§14.2): it bounds the guesses at one `tempToken`.
Every login mints a new one, so on its own it bounds nothing per account — a
caller who can log in again and again (the password, or under
`twoFactor.required` with the reset mail wired, the mailbox) gets a fresh budget
each time, and a six-digit code falls in hours. This block counts the checks
against the **account** instead, whichever challenge, login or source address
they come through.

What is counted — each request that checks a second factor for an account:

- `POST <prefix>/2fa/verify` (the TOTP code);
- `POST <prefix>/magic-link/verify` and `/sms/verify` in `mode: "2fa"`, the
  second-step link and code (refused outright under `twoFactor.required`, §7.1);
- `POST <prefix>/2fa/verify-setup` with an enrolment token, under
  `twoFactor.enrolOnLogin` (§7.2). A guess there buys nothing — the token's
  holder is handed the secret — but it is the same account checking a code.

Not counted: the login branches of the magic-link and SMS routes, which check a
first factor and are keyed by `rateLimit`; a voluntary enrolment, made with an
access token by a signed-in user.

**The account is read from a verified token.** The core's own verifiers —
`StepUpSubject` for a step-up `tempToken`, `TOTPEnrolmentCaller` for an
enrolment token — check the token's signature, type and lifetime before its
subject is used, exactly as the handler does. A token that does not verify names
no account: the handler refuses it and nothing is counted. So no one can spend
an account's budget without a token the deployment minted for that account,
which takes its first factor; a forged token, an unsigned one or a real one with
another account written into it locks no one out.

**The rule.** Each check is counted before it runs, with the shared counter's
conditional increment, and a check that succeeds (`2xx`) clears the count. Once
an account has made `maxFailures` checks in the current window without one
succeeding, every further check for it answers the `429` of §14.3 — same body,
`Retry-After` to the end of the window — until the window ends. Counting before
the check is what keeps concurrent guesses from slipping under the cap: however
many arrive at once, at most `maxFailures` are evaluated per account per window.
A request that does not reach the code (a malformed body, a CSRF refusal) keeps
its count too; only a holder of a valid token for the account can send one.

**The default, and what it buys.** Ten failed checks per account per window of
a day (86400 s, epoch-aligned like every window here, so it turns at 00:00 UTC):
at most 20 in any 24 hours across the boundary and about 310 in a month. The
core accepts a TOTP code at three time steps (`TOTPSkew` 1), so each guess wins
with a chance of about 3 in 10⁶ and a month of guessing at the cap about 1 in
1 000. What an exhausted budget costs the owner is a wait until the window
ends — `Retry-After` says how long — and only a caller who is already past the
first factor can exhaust it. A deployment that wants shorter lockouts shortens
the window and pays for it in guesses: 10 an hour is about 7 200 a month, a
chance of about 2%. A lock lifts by itself when the window ends, since the
next window is a key nothing has written; to lift one early, delete the counter
item `RL#2fa-account#<subject>#<window index>`, where the subject is the first
16 bytes, in hex, of `sha256("awesome-lambda-auth/2fa-account/v1" NUL tenantId
NUL userId)` and the index is the Unix time divided by `windowSeconds`. There is
no console action for it.

**Off.** `maxFailures: 0`. The cold start then warns that second-factor checks are
bounded per challenge and per address only, and under `twoFactor.required` with
the reset mail wired the loader's warning says the mailbox is then bounded by
nothing per account.

**Where it runs, and on which store.** In the auth router's limiter slot,
inside `rateLimit`: a request the per-challenge or per-address budget refuses
never reaches the cap and spends nothing there. It is its own switch, so it
runs with `rateLimit.enabled: false` or an empty `rateLimit.scope`, and with
either `keyBy`. On DynamoDB the counter is the rate limiter's table (one
conditional write per check, one delete per success), shared by every execution
environment and not routed through the rate limiter's in-process pre-filter,
which cannot follow a count that goes down. On the memory driver it counts in
process, per execution environment, like every limiter there. When the shared
counter cannot be reached the check is not refused for it — the check reads the
same table and would have failed behind it, the argument of §14.5 — but it is
not left unbounded either: it is counted in process instead, so while the
outage lasts the bound is `maxFailures` per account per execution environment,
the floor `rateLimit`'s local tier keeps for it. The cold start's log says so
once, at `WARN`.

### 7.4 `twoFactor.enrolmentTokenTtlMinutes` — how long the enrolment window stays open

The core's `Config.EnrolmentTokenTTL` (`auth.WithEnrolmentTokenTTL`,
`awesome-go-auth` `v0.16.0`): the lifetime of the enrolment token of §7.2, the
window in which `POST <prefix>/2fa/setup` and `/2fa/verify-setup` complete the
enrolment and open the session. It is the token's own `exp`, so `exp - iat` is
the window a client can show. `0`, the default, keeps the core's temp-token
TTL, five minutes, as every earlier release did; otherwise 1 to 30 minutes,
the core's own range, which the loader enforces first so the refusal names the
key. The step-up `tempToken` of `/2fa/verify` keeps its five minutes either way.
It is refused without `twoFactor.enrolOnLogin`, the one mode that mints an
enrolment token: there it would validate and bound nothing.

It is for a realm whose invitees install an authenticator app during their
first sign-in, for whom five minutes from the password to the first code can be
too few.

```json
{"twoFactor": {"required": true, "enrolOnLogin": true, "enrolmentTokenTtlMinutes": 15}}
```

**The window is a security setting, not only a convenience.** It is the same
for whoever holds a copy of the token. For an account with no factor the token
alone completes the enrolment and opens a session, so a copy is worth a
session for as long as it lives — fifteen minutes is three times the default's
exposure. A copy is worth the factor too, and that outlives the token:
`/2fa/setup` answers the same secret for every call with one token and records
nothing, so a copy that calls it before the owner enrols with that token learns
the secret of the factor the owner then enrols, and keeps it after the token has
expired; with the password, it answers the step-up until the factor is
replaced. Treat a leaked enrolment token as a leaked factor: change the password,
then enrol a new factor in its place. A token is refused while the account has
a factor but not spent, so a factor removed before `exp` without a password
change brings the token back (reset the password together with the factor, as
§7.2 says). Keep the window as short as your invitees need. The loader warns at
every start while it is above five minutes, and says nothing for a shorter one,
which only narrows the exposure, nor on a resource server, which reports the
key as unwired.

### 7.5 `twoFactor.changeMaxAgeMinutes` — how recent a second factor must be to change one

Since the `awesome-go-auth` `v0.21.0` pin (core deviation
`changing-a-second-factor-asks-for-a-recent-one`), an access token alone no
longer changes the second factor of an account that already has one — an
enrolled TOTP, or a phone number with SMS delivery wired. These four routes:

- `POST <prefix>/2fa/setup` and `POST <prefix>/2fa/verify-setup` with an access
  token (replacing the authenticator),
- `POST <prefix>/2fa/disable`,
- `POST <prefix>/add-phone`,

act only for a session that presented one of the account's **current** factors
no longer ago than this window: its `mfa_at` is that recent, and the factor it
presented after its first is one the session is bound to and the account still
holds. Otherwise they write nothing and answer one of:

| Answer | When | What the client does |
|---|---|---|
| `403 {"error":"A recent second factor is required: step up and retry","code":"STEP_UP_REQUIRED"}` | the session can step up with one of its factors | `GET <prefix>/2fa/step-up/methods`, `POST <prefix>/2fa/step-up`, then the same request again with the access token the step-up answered |
| `403 REAUTHENTICATION_REQUIRED` | it cannot: a session opened before the factor was set or after it was replaced, an SMS login, a session-less or foreign token | a fresh sign-in with the second factor, then the change within the window |

A first enrolment (an account with no factor), the forced enrolment of §7.2, the
console's factor reset and the `2FA_REQUIRED` refusal of `/2fa/disable` under
§7.1 are unchanged; under §7.1 that refusal comes first.

`0`, the default, keeps the core's ten minutes — long enough to step up, scan a
QR code and type the first code of the new authenticator. Otherwise 1 to 60
minutes, the core's own range, which the loader enforces first so the refusal
names the key. The cold-start line reports the window as deployed
(`twoFactorChangeMaxAgeMinutes`).

```json
{"twoFactor": {"changeMaxAgeMinutes": 5}}
```

A longer window is a longer time in which a stolen access token of a session
that has just logged in or stepped up can replace or remove the owner's factor;
a shorter one makes a slow user step up twice. The gate itself has no switch:
the core's opt-out, `auth.WithSecondFactorChangeWithoutStepUp`, restores the
access-token-alone behaviour that let a stolen token lock the owner out, and
this product does not expose it. A client that offers "replace authenticator",
"disable 2FA" or "change phone" handles `STEP_UP_REQUIRED` as above.

Unlike §7.4, the key is not reported as unwired on a resource server:
`POST <prefix>/add-phone` stays mounted there, outside the gated credential
routes, and is gated the same way.

## 8. `oauth.*`, knob by knob

| Path | Type | Default | Env var |
|---|---|---|---|
| `oauth.providers.<name>.clientId` | string | none; **required** per provider | `AWESOME_AUTH_OAUTH_<NAME>_CLIENT_ID` (google, github) |
| `oauth.providers.<name>.clientSecret` | secret | none; **required** per provider | `AWESOME_AUTH_OAUTH_<NAME>_CLIENT_SECRET` |
| `oauth.providers.<name>.callbackUrl` | string (absolute URL) | none; **required** per provider | `AWESOME_AUTH_OAUTH_<NAME>_CALLBACK_URL` (google, github) |
| `oauth.providers.<name>.authorizationUrl` | string (https, or http on loopback) | none; required for a generic provider, refused on a built-in one | — (file-only) |
| `oauth.providers.<name>.tokenUrl` | string (https, or http on loopback) | as above | — (file-only) |
| `oauth.providers.<name>.userInfoUrl` | string (https, or http on loopback) | as above | — (file-only) |
| `oauth.providers.<name>.scope` | string (space-separated) | the preset's, for a built-in provider | — (file-only) |
| `oauth.providers.<name>.additionalAuthParams` | map | none; layered over the preset's | — (file-only) |
| `oauth.providers.<name>.profileMap` | map | none; the default mapping | — (file-only) |
| `oauth.providers.<name>.native.audiences` | string[] | none — native sign-in off | — (file-only) |
| `oauth.providers.<name>.native.issuers` | string[] | the preset's, for a built-in provider (refused there); required for a generic one with audiences | — (file-only) |
| `oauth.providers.<name>.native.jwksUrl` | string (https, or http on loopback) | as above | — (file-only) |
| `oauth.providers.apple.teamId` | string | none; required on `apple`, refused elsewhere | — (file-only) |
| `oauth.providers.apple.keyId` | string | none; required on `apple`, refused elsewhere | — (file-only) |
| `oauth.providers.apple.privateKey` | secret reference (the `.p8` PEM) | none; required on `apple`, refused elsewhere | `AWESOME_AUTH_OAUTH_APPLE_PRIVATE_KEY` |
| `oauth.providers.<name>.projectId` | string | none | `AWESOME_AUTH_OAUTH_<NAME>_PROJECT_ID` (google, github) |
| `oauth.provisioning.autoCreate` | boolean | `true` | `AWESOME_AUTH_OAUTH_PROVISIONING_AUTO_CREATE` |
| `oauth.provisioning.onEmailMatch` | `conflict`\|`reject`\|`link` | `conflict` | `AWESOME_AUTH_OAUTH_PROVISIONING_ON_EMAIL_MATCH` |
| `oauth.provisioning.requireVerifiedEmail` | boolean | `true` | `AWESOME_AUTH_OAUTH_PROVISIONING_REQUIRE_VERIFIED_EMAIL` |
| `oauth.provisioning.allowLinkOnEmailMatch` | boolean | `false` | `AWESOME_AUTH_OAUTH_PROVISIONING_ALLOW_LINK_ON_EMAIL_MATCH` |
| `oauth.provisioning.linkSecondFactor` | boolean | `false` | `AWESOME_AUTH_OAUTH_PROVISIONING_LINK_SECOND_FACTOR` |
| `oauth.provisioning.allowedEmailDomains` | string[] | none — every domain | `AWESOME_AUTH_OAUTH_PROVISIONING_ALLOWED_EMAIL_DOMAINS` |
| `oauth.provisioning.fieldMap` | map | none | — (file-only) |

### 8.1 Providers

A provider entry under its own name is the whole switch: configure one and
`GET <apiPrefix>/oauth/<name>` starts a flow, configure none and every provider
answers the reference's `404 {"error":"<Provider> OAuth not configured"}`.

**`google` and `github` are the reference's two hard-coded strategies** and
arrive as presets: the endpoints, the scopes and Google's `access_type=offline`
come from the imported core, and a document that tries to point either of them
at another authorization server is refused by name. Three fields are still
yours, because none of them is an endpoint: `scope` (a deployment that needs one
more consent scope should not have to fork a provider), `additionalAuthParams`
(layered over the preset, so an entry replaces the preset's key of the same
name) and `profileMap`.

**Any other name is a generic OIDC/OAuth2 provider** and must bring
`authorizationUrl`, `tokenUrl` and `userInfoUrl`. They must be `https`, with one
carve-out: **outside production**, a loopback host (`127.0.0.1`, `::1`,
`localhost`) may use plain `http`, because such a request never leaves the
machine and an identity provider running beside the process has no name to hold
a certificate for. That is the carve-out RFC 8252 §8.3 makes for the same
reason. It stops at `deployment.environment: production`, where the premise
fails: nothing can run beside a Lambda, and `127.0.0.1` there is the runtime
API — so a production document pointing `tokenUrl` at loopback would POST the
client secret to the execution environment's own control plane, and is refused.

`clientSecret` is a secret-tagged knob like the signing secrets: a
`{"secretsManager": …}` / `{"ssmParameter": …}` reference in the document, or
`AWESOME_AUTH_OAUTH_<NAME>_CLIENT_SECRET` (development) — never a value in the
document.

`callbackUrl` is what the provider redirects back to, and it must be the URL you
registered with that provider. The SAM template derives it —
`<PublicUrl><ApiPrefix>/oauth/<provider>/callback` — and refuses a provider with
no `PublicUrl` to derive it from.

**A provider needs `stores.enable.linkedAccounts`, and it is not on by default.**
The linked-accounts store is where a provider identity is bound to an account,
and the core's callback refuses before it does anything without it: the
authorization redirect still goes out, the person still consents, and the
callback answers `501 {"error":"Feature not supported by the configured stores",
"code":"NOT_IMPLEMENTED"}`. A half-wired login nobody is told about is exactly
what `RS-11` exists to prevent, so **a configured provider with the store off
refuses to start**, naming `stores.enable.linkedAccounts`. The SAM template sets
`AWESOME_AUTH_STORES_ENABLE_LINKED_ACCOUNTS=true` whenever a provider parameter
is set, so a stack deployed from it never meets this; a document-configured
deployment has to say so itself:

```json
{"stores": {"enable": {"linkedAccounts": true, "pendingLinks": true}}}
```

`pendingLinks` in that snippet is the second store and a separate decision:
§8.2 covers what `onEmailMatch: conflict` needs it for, and §8.3 what the state
nonce uses it for.

`projectId` is accepted because the reference carries it and nothing reads it;
it is reported at cold start as a knob this build cannot honour, the same way
the mailer's endpoint is.

**`profileMap`** replaces the reference's `mapProfile` function with
expressions, and is what makes a provider whose userinfo document is not
OIDC-shaped configurable rather than code. The keys are `id` (required),
`email`, `emailVerified`, `name` and `picture`; a value is a `??` chain of
`$.path` segments with an optional quoted literal last, evaluated like
JavaScript's `??` — the first alternative that resolves to something other than
missing or null wins:

```json
{"oauth": {"providers": {"contoso": {
  "clientId": "…",
  "clientSecret": {"secretsManager": "awesome-auth/prod/contoso"},
  "callbackUrl": "https://auth.example.com/auth/oauth/contoso/callback",
  "authorizationUrl": "https://login.contoso.example/oauth2/v2.0/authorize",
  "tokenUrl": "https://login.contoso.example/oauth2/v2.0/token",
  "userInfoUrl": "https://graph.contoso.example/v1.0/me",
  "scope": "openid email profile",
  "profileMap": {
    "id": "$.id",
    "email": "$.mail ?? $.userPrincipalName",
    "name": "$.displayName"
  }}}}}
```

An expression that does not compile **refuses the cold start**, naming the
provider and the field, rather than producing a provider that 500s on its first
callback.

### 8.2 The provisioning policy

The reference has no policy: `findOrCreateUser` is abstract and every integrator
writes the function (`generic-oauth.strategy.ts:169-172`). A deployable product
cannot ask for a function, so the policy is declared. The defaults are the
reference's documented `findOrCreateUser` pattern and the imported core's own
default since its `v0.13.0`: create missing accounts, answer an address another
account holds with the account conflict (the link is made only after an emailed
token proves the address), and admit only addresses the provider verified.

| Knob | What it decides |
|---|---|
| `autoCreate` | May the callback create an account for a provider identity nothing here knows yet? With `false`, the answer is `403 OAUTH_USER_NOT_PROVISIONED` and accounts come from `/register`, an invitation or an admin. |
| `onEmailMatch` | The provider account is unknown, but some account already holds the address it asserts. `conflict` (the default) raises the reference's `OAUTH_ACCOUNT_CONFLICT` — a 302 to `/account-conflict` where the front end drives `/link-request` and `/link-verify`, so the link is made only after an emailed token proves the address; `reject` refuses outright; `link` signs that account in and records the binding, and beside a configured provider it is **refused at start (RS-22)** unless `allowLinkOnEmailMatch` is `true` and `requireVerifiedEmail` is on. **`conflict` needs `stores.enable.pendingLinks`** — see below; the SAM template switches it on with a provider. |
| `requireVerifiedEmail` | Refuse a profile whose `emailVerified` is not positively true (`403 OAUTH_EMAIL_NOT_VERIFIED`). **On by default**: the conflict, a link and a created account are all keyed on the address, and an address the provider did not vouch for proves nothing. Google and GitHub send the claim; a generic provider that sends none is refused on every login until this is turned off explicitly. **Required on a closed realm narrowed by `allowedEmailDomains`** (RS-19, §20): the domain is matched on the address the provider asserts, so without this an unverified address at your domain signs up. |
| `allowedEmailDomains` | Bare domains, matched case-insensitively on the part after the last `@`, with no subdomain matching. Empty admits every address; non-empty refuses a profile with no address at all. |
| `allowLinkOnEmailMatch` | The opt-in `onEmailMatch: link` needs beside a configured provider (RS-22). Turn it on only if every configured provider's addresses are yours to trust. |
| `linkSecondFactor` | On the account-conflict path of `POST /auth/link-verify`, a verified account with a second contact (an enrolled TOTP, or a phone number with SMS delivery) proves it before the provider identity is linked: `403 LINK_SECOND_FACTOR_REQUIRED` with `available2faMethods`; `{"method":"sms"}` sends the code; `{"method","code"}` links (and signs in under `loginAfterLinking`); a wrong code answers `401 LINK_SECOND_FACTOR_INVALID` and burns the token. Magic-link is never offered. An account without a second contact links as before. The core's `Config.LinkSecondFactor` (deviation `link-verify-second-contact`). |
| `fieldMap` | Fills `firstName`, `lastName`, `phoneNumber` and `role` on an account the callback **creates**, with `profileMap` expressions over the same userinfo document. A key outside that list, or a value that does not compile, refuses the cold start. |

**`onEmailMatch` is a knob rather than a constant on purpose.** Linking by
address is the account-takeover shape the reference's own store interface warns
about — two providers can assert one address without representing one person —
and the reference's README forbids it ("never auto-link two accounts just
because they share an email"). Hardcoding either answer would put a security
posture in a binary where no operator can see it;
[`docs/spec/decisions.md`](spec/decisions.md) D-20 argues the default.

**Linking claims an unverified account.** When `/link-verify` links on the
conflict path — or the callback links under `link` with a provider-verified
address — to an account whose address was never verified, the core first
removes its password, reset token, TOTP, pending email change and sessions, then
marks the address verified (core deviation `link-claims-an-unverified-account`):
whoever registered the address first keeps nothing on an account its owner has
just proven. Under `email.verification.mode: none` (the default) a
self-registered address counts as verified and the claim never runs, so a realm
with providers and open registration should run `strict`.

**The `/link-request` mail.** With `email.deliveryWebhook.url` set it is posted
to the webhook as kind `account-link` (`userId`, `tenantId`, `email`,
`provider`, `token`, `expiresAt`, `linkBase`, `lang`; the receiver builds the
link and posts the token to `/link-verify`). Otherwise the mailer sends it with
the verification template; with neither, the route answers success and sends
nothing. The cold-start `oauth wiring` line reports `linkTokenDelivery`
`webhook`, `ses` or `none`.

**`conflict` is the one mode with a store dependency.** Its entire answer to a
conflict is to *stash* it — address, provider, provider account id — so that the
`/link-request` the front end makes next can resolve who is being linked to
what. That stash lives in `stores.enable.pendingLinks`, which is off by default
(only `users`, `sessions` and `tokens` are on). With the store off the core
skips the stash silently: the browser is still sent to
`/account-conflict?provider=…&code=OAUTH_ACCOUNT_CONFLICT&email=…`, and
`/link-request` then has nothing to identify. So **`onEmailMatch: conflict` with
`stores.enable.pendingLinks` off refuses to start** (`RS-11`), naming the mode
and pointing at the store. The SAM template sets
`AWESOME_AUTH_STORES_ENABLE_PENDING_LINKS=true` whenever a provider client id is
set; a document-only deployment enables the store itself. `link` and `reject` have no such dependency — but see
§8.3 for the other thing that store buys.

### 8.3 Redirects, and the one rule that refuses to start

Where the callback sends the browser is decided by the same two values every
emailed link is built from (§5.1): the canonical site, and the allowlist
`email.siteUrls` ∪ `http.cors.origins`. The flow carries the origin it started
from inside a signed `state`, and the callback honours it only if it is still
allowlisted; anything else falls back to the canonical site.

**A configured provider with an empty allowlist refuses to start** (rule
`RS-11`). The callback answers with a fresh session in a `Set-Cookie`, so where
it sends the browser is a credential-bearing redirect, and with nothing
allowlisted the reference honours whatever origin the state names
(`docs/spec/reference-issues.md` N1). The core signs its states, which is why it
can reproduce that behaviour safely for an embedder; a deployment also has to
survive the day the signing secret is what went wrong, and an allowlist is the
defence that does not depend on the signature holding.

**The state's other defence is a store key.** `stores.enable.pendingLinks` is
also where the flow records the state's nonce on the way out and consumes it on
the way back, which is what makes a state single-use rather than replayable for
the whole of its TTL. With the key off — the default — the core skips both
halves and falls back to the reference's behaviour: signed and time-bounded,
replayable in between. That is not refused, because it is not a broken
deployment; it is reported at every cold start on the `configured knob is not
wired to the auth core` line (§2), with the path and the remedy. Turn it on and
the nonce becomes single-use.

### 8.4 The second factor on the callback

The callback asks what `POST /login` asks: an account with TOTP enrolled, a
per-user `require2FA`, or `twoFactor.required` is not signed in by a provider.
The browser is redirected to `<site>/auth/2fa?tempToken=…&methods=…` (plus
`&code=2FA_SETUP_REQUIRED` when the account must enrol first) with no session
cookie, and the page completes the step-up as after a password login. This is
the reference's `handleOAuthLogin` (`auth.router.ts:1298-1313`), built on the
state's origin and the API prefix rather than on the success redirect (core
deviation `oauth-2fa-redirect-is-built-on-the-conflict-origin`). `/link-verify`
with `loginAfterLinking` answers such an account with the `/login` challenge
body and no session (core `link-verify-asks-for-the-second-factor`).

Before the core's account-linking hardening the callback signed such an account
in without the factor; that was the product deviation
`oauth-callback-skips-the-second-factor`, now retired
([`docs/deviations.md`](deviations.md) §1.1). Under `twoFactor.required`, RS-20
still refuses `oauth.providers` (§7.1).

### 8.5 Native sign-in with a provider id token

A native app (Android, iOS, or a web app using the provider's own SDK, such as
Google Sign-In) does not go through the browser redirect: it gets the
provider's OpenID Connect **id token** itself and exchanges it here.

```
POST <apiPrefix>/oauth/<name>/native
{"idToken": "<the provider's id token>", "nonce": "<the raw nonce>"}
```

The app generates a random raw nonce (16 to 512 characters), gives the provider
only its SHA-256 in lowercase hex when it asks for the token, and sends the raw
value here; a token copied without its raw nonce cannot be exchanged. The token
must be RS256 under a key the provider's JWKS publishes, carry one of the
issuers, name one of `native.audiences` in `aud` (and such an `azp` when `aud`
lists several), have a future `exp`, and is spent once. Refusals: `401
OAUTH_ID_TOKEN_INVALID` (signature, unknown key, issuer, audience, expiry),
`401 OAUTH_NONCE_MISMATCH`, `401 OAUTH_ID_TOKEN_REPLAYED`, `503
OAUTH_PROVIDER_UNAVAILABLE` when the provider's keys cannot be read. The
account is resolved by the §8.2 policy, as on the callback; the account
conflict is `409 {"code":"OAUTH_ACCOUNT_CONFLICT","provider","email"}`, after
which the app goes on with `POST /link-request` and `/link-verify` exactly as
the conflict page does; the token is spent by then, so after `/link-verify` the
app asks the provider for a fresh one and posts it again. The single-use check
is keyed on the token's signing input, so a re-spelled signature is the same
token; a read of the record that fails is `500`, not a pass. It is a read then
a write on the pending-links store, so two presentations of one token racing
each other can both pass; both still need the raw nonce. The answer is `POST /login`'s: the session (tokens in
the body under `X-Auth-Strategy: bearer`, cookies otherwise) or the
second-factor challenge (§8.4).

It is off unless `native.audiences` lists at least one client id: every client
id the app's tokens are issued to (for Google, the Android, iOS and web client
ids; they need not be `clientId`). On `google` that is all there is to set:
the issuers (`https://accounts.google.com`, `accounts.google.com`) and the keys
(`https://www.googleapis.com/oauth2/v3/certs`) come from the core's preset, and
`native.issuers` and `native.jwksUrl` are refused there as an endpoint override
is. A generic provider must bring both, under the same `https`-or-loopback rule
as its endpoints (§8.1). `github` issues no id token, and `native` on it is refused.

```json
{"oauth": {"providers": {"google": {
  "clientId": "1234-web.apps.googleusercontent.com",
  "callbackUrl": "https://auth.example.com/auth/oauth/google/callback",
  "native": {"audiences": [
    "1234-web.apps.googleusercontent.com",
    "1234-android.apps.googleusercontent.com",
    "1234-ios.apps.googleusercontent.com"
  ]}
}}}}
```

**Native sign-in needs `stores.enable.pendingLinks`** as well as
`linkedAccounts`: the spent-token record lives there. Without it the core
answers the route `501`, so RS-11 refuses `native.audiences` at start-up,
naming the store (§8.3). The reference has no native route (core deviation
`oauth-native-id-token-sign-in`, [`docs/deviations.md`](deviations.md)).

### 8.6 Sign in with Apple

`apple` is the third built-in provider name (the core's `AppleProvider`; the
reference has no Apple strategy, core deviation
`sign-in-with-apple-and-revocation-on-deletion`). It signs in **through the
native route only** (§8.5): Apple answers a browser authorization that asks
for name or email with a `form_post` to the callback, which this build does
not serve, so `GET <apiPrefix>/oauth/apple` answers the 404 "not configured"
stub. A web front end uses Sign in with Apple JS in popup mode, which hands the
page the same id token and code an app gets, and posts them to the native route.

```json
{"oauth": {"providers": {"apple": {
  "clientId": "com.example.app.web",
  "callbackUrl": "https://auth.example.com/auth/oauth/apple/callback",
  "teamId": "ABCDE12345",
  "keyId": "FGHIJ67890",
  "privateKey": {"secretsManager": "auth/apple-signin-key"},
  "native": {"audiences": ["com.example.app", "com.example.app.web"]}
}}}}
```

- `native.audiences` is required: the app's bundle id, and the Services ID when
  the web signs in too. Without it the block configures nothing usable and is
  refused. Apple's issuer (`https://appleid.apple.com`), its keys
  (`/auth/keys`), token endpoint (`/auth/token`) and revocation endpoint
  (`/auth/revoke`) come from the preset; overriding any endpoint, `native.issuers`
  or `native.jwksUrl` is refused as on `google`.
- `teamId`, `keyId` and `privateKey` replace `clientSecret`, which is refused:
  Apple authenticates the client with an ES256 JWT minted per request from the
  `.p8` key (5 minutes, `sub` the client id the user's authorization was made
  with). `privateKey` is a secret reference like every other (Secrets Manager →
  SSM → environment); a PEM stored with its line breaks escaped as `\n` is
  accepted. A key that is not a PKCS #8 P-256 PEM stops the cold start, naming
  the path and never the key. RS-11 names every one of `clientId`, `teamId`,
  `keyId`, `privateKey` that is missing. `callbackUrl` is optional: when set it
  is the `redirect_uri` of a code the web obtained under `clientId` (the
  Services ID).
- `email_verified` and `is_private_email` arrive as booleans or as the strings
  `"true"`/`"false"`; both forms count. A "Hide My Email" relay address
  (`…@privaterelay.appleid.com`) is the account's verified address, so it passes
  `requireVerifiedEmail` (§8.2). Mail to it reaches the person only from the
  sending domains registered with Apple.
- Apple puts the person's name in no token: the app gets it once, on the first
  authorization, and may send it as `givenName` / `familyName` beside the token.
  They name an account the sign-in creates and nothing else.

**The grant is revoked when the account is deleted.** The app should also send
the single-use `authorizationCode` Sign in with Apple returned. The route
exchanges it under the client the id token was issued to, checks that the
answer's id token names the same person, and keeps Apple's refresh token on
the linked account (the DynamoDB link item's `revocationToken`, on the
canonical item only, never in the index and never in `GET /linked-accounts`).
`DELETE <apiPrefix>/account` then revokes it at Apple once
(`token_type_hint=refresh_token`) and deletes the account's links, as App Store
Review Guideline 5.1.1(v) asks. A failed exchange does not fail the sign-in (the
next sign-in with a code stores the token) and is logged at warning level as
`oauth authorization code not exchanged; no grant kept for revocation` — a
wrong `teamId`, `keyId` or `privateKey` shows there first, since the id-token
sign-in itself needs no client secret. A failed revocation does not undo the
deletion and is logged at warning level as `oauth grant not revoked on account
deletion`, with the user id, the provider account and no token; so is an Apple
link that never kept a token (the account only ever signed in without a code),
whose grant stays alive at Apple until the person removes the app in their
Apple ID settings. A realm that deletes accounts through the console or a back
office instead turns on `admin.deleteUserRevokesProviderGrants` (§16.10) to
have `DELETE <admin>/api/users/{id}` revoke the same way.

## 9. `idProvider.*`, knob by knob

Identity-provider mode makes the deployment an OIDC issuer. The full surface —
what it serves, what it deliberately does not do, and how a key is rotated — is
[docs/oidc.md](oidc.md); this section is the knobs.

| Path | Type | Default | Env var |
|---|---|---|---|
| `idProvider.enabled` | boolean | `false` | `AWESOME_AUTH_IDP_ENABLED` |
| `idProvider.kmsKeyId` | string | none | `AWESOME_AUTH_IDP_KMS_KEY_ID` |
| `idProvider.kmsPreviousKeyIds` | string[] | none | `AWESOME_AUTH_IDP_KMS_PREVIOUS_KEY_IDS` |
| `idProvider.privateKey` | secret (PEM) | none | `AWESOME_AUTH_IDP_PRIVATE_KEY` |
| `idProvider.issuer` | string (https) | `deployment.publicUrl` + `http.apiPrefix` | `AWESOME_AUTH_IDP_ISSUER` |
| `idProvider.jwksPath` | absolute path | `/.well-known/jwks.json` | `AWESOME_AUTH_IDP_JWKS_PATH` |
| `idProvider.jwksCorsOrigins` | string \| string[] | `"*"` | `AWESOME_AUTH_IDP_JWKS_CORS_ORIGINS` |
| `idProvider.clients[]` | object[] | none | — (file-only) |
| `idProvider.accessTokenTtl` | ms-syntax | `30d` | reported as unwired, see below |
| `idProvider.refreshTokenTtl` | ms-syntax | `90d` | reported as unwired, see below |
| `idProvider.publicKey` | PEM | none | reported as unwired, see below |

**The switch is the same one the reference uses.** Mode is on when `enabled` is
true *or* key material is present, so a document that names a key and forgets the
flag does not come up with the IdP silently off. `kmsKeyId` counts as key
material for the same reason `privateKey` does.

**Not on a realm with `twoFactor.required`.** `POST <prefix>/authorize` signs a
user in with the core's password login, which has no second-factor step there:
under the policy it refuses every account — `401 invalid credentials`, the same
answer a wrong password gets — and issues no code, so no relying party can
complete a sign-in. It fails closed, which is why it loads; the loader warns at
every start (§7.1). Run the identity provider on a realm without the policy.

### 9.1 The signing key: `kmsKeyId` or `privateKey`, never both

Rule RS-4 refuses a deployment that sets both, in every environment — nothing
would decide which key signs, and the `kid` in a token, the key in the JWKS
document and the key that actually signed could all disagree. In production it
refuses a deployment that sets neither; in development the core generates an
ephemeral key and the cold-start log says what that costs (every token becomes
unverifiable at the next cold start).

`kmsKeyId` is the production path, and the reason is not ceremony: a PEM is a
value the function reads and holds, so anything that can make it emit a string
takes the issuer's identity with it. A KMS key cannot be exported — the function
holds `kms:Sign` on one ARN, `kms:GetPublicKey` on that one and on the keys being
retired (§9.2), and nothing else at all. The SAM template creates one and
scopes the policy to it; the key costs **USD 1.00 per month**, plus about USD
3.00 per million tokens signed.

Identity-provider mode and `resourceServer.enabled` are mutually exclusive (§10).

### 9.2 `kmsPreviousKeyIds` — rotating without a flag day

Keys listed here sign nothing and are published in the JWKS document after the
current one, so a token minted before a rotation keeps verifying until it
expires. The `kid` is derived from the key material rather than being the
reference's fixed constant, which is what makes the whole rotation additive; the
procedure is [oidc.md](oidc.md) §3, and the divergence is registered as
`idp-kid-derived-from-key-material`.

Each id here is read with `kms:GetPublicKey` at cold start, so the function's
policy has to cover it: an ARN listed but not granted fails the init naming
`idProvider.kmsPreviousKeyIds`, rather than serving an incomplete document. On
the SAM stack, one parameter does both halves (`IdpPreviousKmsKeyArns`).

### 9.3 `idProvider.clients[]` — the relying parties

File-only: a client is an array of objects and no environment variable expresses
one.

```json
{"idProvider": {
  "enabled": true,
  "kmsKeyId": "arn:aws:kms:eu-west-1:000000000000:key/11111111-2222-3333-4444-555555555555",
  "clients": [{
    "clientId": "console",
    "name": "Ops console",
    "clientSecret": {"secretsManager": "awesome-auth/prod/idp-console"},
    "redirectUris": ["https://console.example.com/callback"]
  }]
}}
```

Each client's secret is an ordinary secret knob keyed by **client id**, not by
position: `AWESOME_AUTH_IDP_CLIENT_CONSOLE_SECRET`, or its `_SECRETSMANAGER`
form. Inserting a client at the top of the list therefore does not move any other
client's variable.

Refused at start: a client with no secret, a client with no redirect URI, a
duplicate client id, and a redirect URI that is neither https nor http on a
loopback host. [oidc.md](oidc.md) §5 says what each of those would otherwise
break. No clients at all is a **warning**, not a refusal — publishing a signing
key and nothing else is exactly what the reference's `idProvider` block is for.

### 9.4 The three knobs that are reported rather than honoured

`idProvider.accessTokenTtl` and `idProvider.refreshTokenTtl` govern the RS256
token pair `auth.IssueIdPTokenPair` mints, and no mounted route calls it — the
OIDC token endpoint returns the HS256 session pair, which is decision D-3 and the
reference's own posture. Set `security.jwt.accessTokenTtl` instead; that is the
lifetime `/token` reports as `expires_in` and the one the token really has.
`idProvider.publicKey` is never read because the JWKS document is built from the
signing key's own public half. All three are named, with their paths, in the
cold-start log.

## 10. `resourceServer.*`, knob by knob

The mirror image: this deployment mints nothing and verifies tokens another
issuer signed.

| Path | Type | Default | Env var |
|---|---|---|---|
| `resourceServer.enabled` | boolean | `false` | `AWESOME_AUTH_RS_ENABLED` |
| `resourceServer.jwksUrl` | string (https) | none; **required** when enabled (RS-8) | `AWESOME_AUTH_RS_JWKS_URL` |
| `resourceServer.issuer` | string | none; unset means `iss` is not checked | `AWESOME_AUTH_RS_ISSUER` |
| `resourceServer.jwksCacheTtlMs` | integer > 0 | `3600000` | `AWESOME_AUTH_RS_JWKS_CACHE_TTL_MS` |
| `resourceServer.jwksFetchTimeoutMs` | integer > 0 | `5000` | `AWESOME_AUTH_RS_JWKS_FETCH_TIMEOUT_MS` |

**Turning it on unmounts the credential surface.** All twenty-one routes that
create, prove, deliver or change a credential — `/register` and `/login` among
them — answer 404. Do not turn it on for a stack that is supposed to log people
in.

**Not together with identity-provider mode.** Both on is refused at cold start by
rule `IDENTITY`, naming `resourceServer.enabled` and the three knobs that make
the IdP active. The identity provider mounts `POST <prefix>/authorize`, which
takes an email and a password, so the combination would serve a credential route
from a deployment whose configuration says it has none. To publish a signing key
without logging anyone in, run the identity provider with no clients (§9.3).

**The verifier guards your routes, not these** — and in this artifact, nothing.
It is built at cold start with the cache and timeout above and exposed as
`App.ResourceServerGuard`, and the auth routes that remain keep verifying this
instance's own HS256 session, because the commonest resource-server deployment is
the hybrid that needs exactly that. `cmd/auth` mounts the guard on nothing: every
route it serves is the imported adapter's, and there is no second binary and no
SAM wiring that consults it. So on a deployed stack this knob removes twenty-one
routes and adds no verification; the export is for a host that embeds this
package, and the cold-start log line says exactly that. [oidc.md](oidc.md) §4 has
the reasoning.

**`security.jwt.accessTokenSecret` is still required**, even though RS-1 exempts
it here: the auth core needs one to build, and the verifier's cookie path reads
it. The cold start refuses by name rather than letting the core complain about a
knob you were told to leave out.

**`security.jwt.refreshTokenSecret` is not read.** No route here verifies a
refresh token (`/refresh` is one of the twenty-one), so RS-1 does not check it and
the core is not given it — whatever its length — and the cold start reports a
configured one as unwired. The routes a resource server still mounts that open
a session (the OAuth callback, `/link-verify`) sign the refresh token with the
access secret, as every release did before the secret was wired; nothing here
can redeem it.

## 11. `runtimeSettings.*`, knob by knob

The one block of this document that an administrator changes without a
deployment. Everything else here is fixed at cold start; these three keys are
seeds for a store the admin surface patches at run time.

| Path | Type | Default | Env var |
|---|---|---|---|
| `runtimeSettings.require2fa` | boolean | `false` | `AWESOME_AUTH_RUNTIME_SETTINGS_REQUIRE_2FA` |
| `runtimeSettings.enabledWebhookActions` | string[] | none (absent, which is not the same as `[]`) | `AWESOME_AUTH_RUNTIME_SETTINGS_ENABLED_WEBHOOK_ACTIONS` |
| `runtimeSettings.lazyEmailVerificationGracePeriodDays` | integer | `7` | `AWESOME_AUTH_RUNTIME_SETTINGS_LAZY_EMAIL_VERIFICATION_GRACE_PERIOD_DAYS` |

Any of them needs `stores.enable.settings`, and a document that declares one
without it is refused by name (rule `STORE_REQUIRED`). Both drivers back the
store: the DynamoDB one keeps it as a single item on its own `SETTINGS`
partition ([data-model.md](spec/data-model.md) §1.8), the memory driver holds it
per execution environment — which for this block is worse than for the others,
since an administrator's toggle is then invisible to every other environment and
gone on the next cold start. RS-12 already refuses the memory driver in
production.

The store may also be switched on with no `runtimeSettings` block at all. That
is a normal deployment: the settings start empty and the admin surface fills
them.

### 11.1 The seed is a seed, and the store wins forever after

The document is applied **once per key, and only to keys the store does not
already hold**. A value an administrator saves through the admin surface is
never overwritten by a redeploy — not on the next cold start, and not on any
later one. Registered as the deviation
`runtime-settings-seed-only-fills-absent-keys` ([deviations.md](deviations.md)),
the sibling of `templates-dir-only-seeds-absent-ids`.

Two consequences worth knowing before you write the block.

**Changing a seeded value in the document does nothing.** Once the key is in the
store, the document has no further say. Change it through the admin surface, or
delete the key from the store.

**A key left at its default is not seeded**, and that is what keeps the block
usable over time: adding `require2fa: true` to a document months from now is
applied on the next cold start, because nothing ever wrote that key. Had the
schema's own `false` been seeded on day one, the later declaration would have
arrived inert. "Declared" therefore means *moved off the default*, which is the
same test that decides whether the block requires the store.

A corollary for `enabledWebhookActions`: **absent and `[]` are different
declarations.** Absent says nothing and seeds nothing; `[]` is the administrator
switching every inbound-webhook action off, and it is seeded, stored and served
as an explicit empty list. The core carries a custom encoder to keep that
difference alive, and so does the store.

### 11.2 What this build actually reads

One key, on one route. `require2fa` is consulted by
`POST <prefix>/2fa/disable`, which answers `403` `2FA_REQUIRED` when it is true —
the reference's behaviour at `auth.router.ts:890-896`. It is a *system policy*
term, so it refuses the disable regardless of whether that account has a second
factor enabled. **It does not make a login ask for a second factor** — in the
reference or here. That is `twoFactor.required` (§7.1), which also refuses the
disable, with or without this store.

The other two are stored and handed back, and nothing in this build acts on
them. Both are named, with their paths, in the cold-start log:

- `enabledWebhookActions` is the global allowlist the inbound-webhook sandbox
  intersects with each webhook's own `allowedActions`. That sandbox belongs to
  one route, `POST <tools>/webhook/{provider}`, mounted with
  `tools.enabled` and `tools.inboundWebhooks.enabled` and a script runner named
  (RS-15, §17.5) — which is when the list is read, and the only time; with the
  route off it is stored and read by nothing, and reported as such.
- `lazyEmailVerificationGracePeriodDays` is read by nothing **here or in the
  reference**: the reference's admin UI displays it and its server never computes
  a verification deadline from it ([config-schema.md](spec/config-schema.md)
  §1.19 `[MISMATCH]`), and the imported core stores it and hands it back
  unchanged. Seed it if you want the admin surface to show a declared value; do
  not expect a login to be refused on it.

Leave both set if the same document is deployed to another port in the family —
nothing in this build reads them, and both become live here without the document
changing.

**Two keys the reference's settings store has and this block does not.**
`requireEmailVerification` and `emailVerificationMode` are storable through the
admin surface and are §1.19's other `[MISMATCH]` row: no login path reads them,
in the reference or here. The knob that does decide a login on this deployment is
`email.verification.mode` (§5), and it is deliberately not copied into the
settings store — a second place for the same non-effect to be discovered from is
worse than none. The branding keys under `ui.*` belong to the settings store too
and arrive with the hosted UI.

## 12. `docs.*`, knob by knob

The two documentation routes: `GET <prefix>/openapi.json`, the generated OpenAPI
document, and `GET <prefix>/docs`, the Swagger UI page that reads it. Both come
from the imported adapter — nothing in this binary mounts a route under the api
prefix — and both are unguarded, exactly as the reference registers them
(`src/router/auth.router.ts:1651-1677`).

| Path | Type | Default | Env var |
|---|---|---|---|
| `docs.swagger` | `true` \| `false` \| `auto` | `auto` | `AWESOME_AUTH_DOCS_SWAGGER` |
| `docs.basePath` | absolute path | `http.apiPrefix` (so `/auth` unless you moved it) | `AWESOME_AUTH_DOCS_BASE_PATH` |

### 12.1 What `auto` resolves to

`auto` is **on outside production and off in it**, resolved against
`deployment.environment`:

| `docs.swagger` | `deployment.environment` | Both routes |
|---|---|---|
| `true` | anything | mounted |
| `false` | anything | 404 |
| `auto` | `development` | mounted |
| `auto` | `production` | 404 |

That reproduces the reference's `swagger === true || (swagger !== false &&
NODE_ENV !== 'production')` (`src/router/auth.router.ts:1652-1654`) with one
substitution: a configuration knob in place of a process variable. The
substitution is not this product's idea — the imported core takes a plain
boolean and says why, that a library whose routes appear and disappear with a
variable it never sees configured is one nobody can reason about from its own
configuration — so resolving `auto` is the host's job, and `cmd/auth/docs.go` is
where it happens.

**The consequence is that a deployment which says nothing gets neither route.**
`auto` is the default here and `production` is the default environment, so
silence is 404 on both; the reference reads an unset `NODE_ENV` as "not
production" and serves both. That is the `production-by-default` deviation
([deviations.md](deviations.md)), whose text names swagger as one of the three
things the default tightens. Say `deployment.environment: development` and the
routes appear.

The cold-start log says which way it went, on every start: `documentation routes
mounted` with both paths, or `documentation routes not mounted` with the knob and
the environment that decided it.

### 12.2 `docs.basePath` moves the description, never the mount

It is the reference's `swaggerBasePath` (`src/router/auth.router.ts:133-139`,
read at `:1657`) and the core's `DocsOptions.BasePath`, and all three mean one
thing: the base the served document writes its path items under, and the base of
the spec URL the Swagger page fetches. **The two routes are always served under
`http.apiPrefix`.** The reference's own doc comment — "Base path where the auth
router is mounted" — is the misleading one; nothing mounts anything from this
value, there or here.

Unset, it is the resolved `http.apiPrefix`, so the document describes the paths
this deployment actually answers and no one has to think about it. Set it only
when a reverse proxy makes this stack reachable from outside under some other
path, so that a reader who fetches what the document names gets a real response.
Set it to anything else and the deployment publishes a document describing paths
it does not serve — which is why a base path that differs from the mount is
called out by name in the cold-start log rather than quietly honoured.

### 12.3 The page puts a third-party script on the auth origin

The Swagger page is the reference's, reproduced byte for byte by the core, and
it loads `swagger-ui-dist@5` from the **unpkg CDN with no subresource
integrity** (`src/router/openapi.ts:1646-1669`). Whatever unpkg serves then
executes same-origin with this deployment's cookies — the CSRF cookie included,
which is readable from JavaScript by design, because the double-submit pattern
requires the client to read it. A bad day at that CDN is a credential-reading
script on your auth origin.

**This is not a refuse-to-start rule, and that is a decision.** The core's
`DocsOptions.Enabled` is one switch for the page *and* for the machine-readable
document; every adapter mounts both under it; this binary may add no route under
the api prefix and does not fork the core. So a refusal aimed at the page would
take the document with it and refuse a production deployment for wanting the one
artefact in the pair that carries no script at all — leaving one move, turning
both off, which is the state the operator was trying to leave. The house rule
that "forgetting to name the environment should tighten, not loosen" is already
satisfied by §12.1: reaching this takes two deliberate statements,
`docs.swagger: "true"` and `deployment.environment: "production"`, in one
document. The fix that would let the product be stricter is upstream's — a
spec-only mode, or a page served from assets the library vendors — and it is
recorded as an upstream ask rather than worked around here.

**What the deployment does instead**, in three parts:

- **It warns at deploy time.** `docs.swagger: true` in production raises a
  configuration warning naming the CDN and the cookie it can read. It is a
  warning and not a log line so that the deployment tooling, which reads
  `Config.Warnings()` before an upload, shows it before the stack has it.
- **It sends a `Content-Security-Policy`** on both documentation responses,
  together with `X-Content-Type-Options: nosniff` and `Referrer-Policy:
  no-referrer`. The page's policy allows the one CDN origin its own HTML names
  and denies everything else: no `fetch` or XHR off this origin, no image
  beacon, no form action, no nested frame, no rewritten `<base>`, and no framing
  of the page itself. The document's is `default-src 'none'` with the same two
  denials. Registered as the deviation
  `docs-page-carries-a-content-security-policy` ([deviations.md](deviations.md)),
  since the reference sends no header of the kind.
- **It keeps the two routes together.** The served document describes both paths,
  so a deployment answering one and 404ing the other would publish a document
  that lies about its own surface.

**Be clear about what the policy buys.** It narrows the hazard; it does not
close it. A compromised bundle still executes same-origin, can still read
`document.cookie`, and can still put what it read into a top-level navigation,
which no CSP directive in any shipping browser prevents. What goes are the quiet
channels. If that is not good enough for your deployment — and on anything
facing the internet it should not be — the answer is `docs.swagger: false`, or
`auto` with `deployment.environment: production`, and reading the document from
a checkout instead.
## 13. `stores.migration.*` — where your users are coming from

The one block in this schema with no counterpart anywhere in the reference: the
reference is a library mounted in front of a store somebody already populated,
and a deployable product has to answer the question of how the users got there.
With the block unset — the default — nothing here is constructed and every route
answers exactly what it answered before the block existed.

| Path | Type | Default | Env var |
|---|---|---|---|
| `stores.migration.source` | `cognito` | none — **empty is the off switch** | `AWESOME_AUTH_STORES_MIGRATION_SOURCE` |
| `stores.migration.userPoolId` | string | none; **required** with a source (RS-13) | `AWESOME_AUTH_STORES_MIGRATION_USER_POOL_ID` |
| `stores.migration.region` | string | none; **required** with a pool id (RS-13) | `AWESOME_AUTH_STORES_MIGRATION_REGION` |
| `stores.migration.clientId` | string | none — no client id, no login-path dependency | `AWESOME_AUTH_STORES_MIGRATION_CLIENT_ID` |
| `stores.migration.mode` | `import-only`\|`dual-read` | `import-only` | `AWESOME_AUTH_STORES_MIGRATION_MODE` |

**`source` is the switch, and nothing else is.** A pool id, an app client or a
mode written without one is refused (`RS-13`), because a block that reads as
configured and does nothing is the shape of an operator who turned the migration
off by deleting the wrong line.

**`region` is not inherited** from `stores.connection.region`. The commonest
migration is out of a pool in another region or another account, and a pool
addressed in the wrong region answers "no such user" for every single person —
indistinguishable from an empty pool. It is demanded rather than guessed.

**`clientId` is the second switch, and the one you clear first.** It names an
app client in the pool, and it is what makes just-in-time password migration
possible: `AdminInitiateAuth` is a client-scoped call. The app client must allow
`ADMIN_USER_PASSWORD_AUTH` and must have **no client secret** — one with a secret
needs a `SECRET_HASH` this product does not compute, and the failure is reported
by name in the log rather than as "wrong password" on every login. With the
client id empty the deployment still imports and still dual-reads; it simply
never calls the pool from a login. That is the posture of a stack whose bulk
import has finished.

**`mode: dual-read` costs one `AdminGetUser` per lookup miss**, on
unauthenticated routes, and is bounded per address and globally by a token
bucket per execution environment. Use it while the bulk import is incomplete and
turn it back to `import-only` afterwards.
[cognito-migration.md](cognito-migration.md) §4 has the numbers and the
reasoning.

**Only the `dynamodb` driver.** The migration marker is a profile attribute, and
there is nowhere else in this build it survives a cold start; `RS-13` refuses any
other driver rather than letting a memory-backed stack re-provision the same
person from Cognito on every execution environment, forever, on an
unauthenticated route.

**Nothing about the migration reaches the wire.** The marker is store-private: it
never enters `auth.User`, so `GET <prefix>/me` cannot disclose it, and no
deviation is registered for it. The one thing a migrated account does carry in
its `metadata` is `imported` — the source attributes the import mapped there,
which is your data and is opt-out per attribute in the map (§3 of the runbook).
[cognito-comparison.md](cognito-comparison.md) §5 has the detail.

The bulk import is `cmd/migrate`, an operator command and not part of the
deployed artifact. The whole procedure, including what happens on a user that
already exists, a paging failure halfway through and a record with no email, is
[cognito-migration.md](cognito-migration.md).

```json
{
  "stores": {
    "driver": "dynamodb",
    "connection": {"tableName": "awesome-auth", "region": "eu-west-1"},
    "enable": {"users": true, "sessions": true, "tokens": true},
    "migration": {
      "source": "cognito",
      "userPoolId": "<region>_XXXXXXXXX",
      "region": "<pool region>",
      "clientId": "<an app client with no secret>",
      "mode": "dual-read"
    }
  }
}
```

## 14. `rateLimit.*`, knob by knob

The built-in rate limiter. It is **net-new to this product**: the reference has
no rate limiting at all — `RouterOptions.rateLimiter`
(`src/router/auth.router.ts:46`) is an empty slot for a host-supplied Express
middleware, and absent it the router collapses the slot to an empty list
(`rl = []`, `:468`) and ships no algorithm. So there is no upstream default to
inherit, every value below is a product decision, and this section is where each
one is argued rather than merely stated.

| Path | Type | Default | Env var |
|---|---|---|---|
| `rateLimit.enabled` | boolean | `true` | `AWESOME_AUTH_RATE_LIMIT_ENABLED` |
| `rateLimit.windowSeconds` | integer > 0 | `60` | `AWESOME_AUTH_RATE_LIMIT_WINDOW_SECONDS` |
| `rateLimit.max` | integer > 0 | `10` | `AWESOME_AUTH_RATE_LIMIT_MAX` |
| `rateLimit.keyBy` | `ip` \| `email` | `email` | `AWESOME_AUTH_RATE_LIMIT_KEY_BY` |
| `rateLimit.scope` | endpoint names | `login, forgot-password, magic-link, sms-code, 2fa-verify` | `AWESOME_AUTH_RATE_LIMIT_SCOPE` (comma-separated) |

**A deployment that says nothing is rate limited**, and that is the whole point
of the default. It is the same house rule `csrf-enabled-by-default` and
`production-by-default` state: a library can leave the choice to whoever embeds
it, a product has to be safe with an empty configuration, and an auth stack that
ships with unlimited login attempts is one that gets credential-stuffed. The
`429` that follows is the registered wire deviation
`rate-limited-routes-answer-429` ([deviations.md](deviations.md)), because it is
a refusal the reference never makes. Set `rateLimit.enabled: false` and you have
the reference's behaviour exactly.

### 14.1 What `scope` names, and which routes each name covers

A scope name is a flow, not a path, because several flows are two routes and an
operator who wants one almost never wants only one half. `internal/config`
validates the vocabulary; `cmd/auth/ratelimit.go` holds the table below, and
`TestEveryScopeNameMapsToRoutes` fails if the two ever disagree.

| Name | Routes | Subject under `keyBy: email` |
|---|---|---|
| `login` | `POST <prefix>/login` | body `email` |
| `register` | `POST <prefix>/register` | body `email` |
| `forgot-password` | `POST <prefix>/forgot-password` | body `email` |
| `magic-link` | `POST <prefix>/magic-link/send`, `POST <prefix>/magic-link/verify` | in `mode: "2fa"`, `sha256(tempToken)`; otherwise body `email` on `/send` and the client address on `/verify` |
| `sms-code` | `POST <prefix>/sms/send`, `POST <prefix>/sms/verify` | in `mode: "2fa"`, `sha256(tempToken)`; otherwise, on `/send`, body `email` when it is not blank and `userId` when it is, and on `/verify`, body `userId` |
| `2fa-verify` | `POST <prefix>/2fa/verify` | `sha256(tempToken)` |
| `refresh` | `POST <prefix>/refresh` | the client address |
| `reset-password` | `POST <prefix>/reset-password` | the client address |
| `verify-email` | `GET <prefix>/verify-email` | the client address |
| `resend-verification` | `POST <prefix>/send-verification-email` | the client address |
| `accept-invitation` | `POST <prefix>/invitations/accept`, mounted only with `invitations.enabled` (§21) | the client address |
| `2fa-step-up` | `POST <prefix>/2fa/step-up` (session step-up, core `v0.20.0`; the `GET …/methods` list is not counted) | the client address |

The subject column is what each route's handler acts on, and §14.2 says how it is
read. On every row, a body that names none of it falls back to the client
address.

The default scope is the five flows `docs/spec/data-model.md` §1.5 row #61 names
— the ones where a guess costs an attacker nothing and where there is no session
to lose. The other seven are nameable and deliberately off: `refresh` and
`verify-email` are spent by a client holding a token it was given, and limiting
them by default would throttle ordinary use of a working deployment to defend
against guessing a 256-bit value. `accept-invitation` is the same kind of
256-bit token, on a route that stays public under `registration.closed`. Before
any token is known to be bad, each call costs a decode, a SHA-256 and a
consistent read of the table, so a realm that turns invitations on names it to
bound a flood from one address. Distributed floods belong at the edge (§14.2).

`2fa-step-up` is the one authenticated route in the table. `POST
<prefix>/2fa/step-up` with `{"method":"sms"}` texts a code to the phone the
session is bound to, and the core budgets the *codes* a session may present
(five, then the session is revoked) but not the *sends*: it leaves those to this
limiter. Off by default, because a TOTP-only deployment has nothing to protect
and a default on an authenticated route would count every step-up of an office
behind one NAT together. A deployment with `sms` delivery that lets its users
step up by SMS names it — `"scope": [..., "2fa-step-up"]` — so a stolen access
token cannot have the deployment text its owner without bound.

**Nothing here mounts a route.** The limiter is a middleware over the whole mux
that matches on the resolved `http.apiPrefix` plus a path suffix, so moving the
prefix moves the limiter with it and the adapter still owns every path under it.

### 14.2 `keyBy`, and why the default is not `ip`

`keyBy: email` makes the budget **per account**. `keyBy: ip` makes it **per
source address**, on every route.

The default is `email`, and the argument is about who gets hurt when the limiter
fires:

* The threat these routes face is credential stuffing and password spraying
  against accounts. That is account-shaped, and an account-keyed counter hits it
  exactly: ten attempts a minute against one address is invisible to a real
  person and is six seconds per guess to an attacker.
* An address-keyed default punishes the wrong people. A corporate NAT or a mobile
  carrier's egress is one address for thousands of users, so one abuser behind it
  spends everybody's budget — and, because the counter is one DynamoDB partition
  key capped at 1 000 WCU, it also concentrates the writes
  (`docs/spec/data-model.md` §2.3, whose own conclusion is that per-IP windows
  must be short and the account-scoped limiter must be the primary control).
* Volumetric defence by source address is a real need and belongs at the edge,
  where a WAF or CloudFront can do it with the whole request rate in view. Doing
  it here would be a worse copy of it, one DynamoDB write at a time.

What `keyBy: email` does **not** do is bound an attacker who names a million
different addresses; each gets its own budget. That is the known limit of
account-keyed limiting, it is the layer above's job, and it is the reason
`keyBy: ip` exists as a choice rather than being removed.

**The subject never comes from a header.** It is the source address the Lambda
event reported, not `X-Forwarded-For`, which the client writes: a limiter whose
subject the caller chooses hands out a fresh budget with every request and is not
a limiter at all.

#### When `keyBy: email` meets a route with no email

Three of the ten scopes carry no address in the body, and `POST /2fa/verify`
carries no identity at all. Each route's subject is what its handler acts on (the
table in §14.1), and a body that names none of it falls back to the client
address. Two alternatives were rejected: one shared sentinel subject would put
every such request in the deployment into a single budget and a single
partition — a self-inflicted outage an attacker triggers by sending an empty
body — and skipping the limiter would leave a six-digit TOTP code unlimited,
which is the single route a limiter is most obviously for.

Where the handler acts on a challenge — always on `/2fa/verify`, and in
`mode: "2fa"` on the passwordless routes — the subject is the `tempToken` that
names it: whoever is guessing the six digits holds one token and presents it
with every guess, so the counter is exactly per challenge. It is not a bound
per account: one who rotates tokens logs in again for each, and `login` allows
`max` logins a window, each minting a challenge good for five minutes
(`TempTokenTTL`), so this budget alone lets an account be asked about
`login.max × 5 min / window × max` codes a window — about 500 a minute at the
defaults. The bound per account is `twoFactor.lockout` (§7.3), which counts the
checks against the account a verified token names. It is hashed because it is a
bearer credential and must not become a partition key in the clear.
Nothing here verifies anything or reads a store — a hash is not a check — so a
refusal still costs nothing downstream.

#### The subject is read the way the route reads it

A subject is a limit only if it is the subject the route then acts on, so the
limiter keeps no reading of the body of its own. It decodes the body with the
decoder the core's handlers use — `encoding/json`, the first JSON value, into
the handlers' own member names — and picks the member the way the handler does,
`mode` included:

* member names match as they match for the handler: case-insensitively, by
  Unicode case folding rather than ASCII case alone;
* a member that appears more than once counts at its last appearance, and a
  `null` leaves the value before it in place;
* only the first JSON value counts; anything after it is ignored, not an error;
* a member the handler ignores in the request's `mode` is ignored here too — the
  `email` and the `userId` of a `mode: "2fa"` request, the `tempToken` of any
  other;
* the body is read to the end of that first value however long it is, because
  the handler reads it that far. The body is already in memory — the Lambda
  event carried it, within Lambda's payload limit — so the cost is one parse of
  what the handler parses anyway, and a refused request pays it once.

A body that does not decode names nothing and falls back to the client address;
the routes refuse such a body with `400` and act on no account. `keyBy: ip`
reads no body at all. `POST <admin>/login` is read the same way (§16.7).

### 14.3 What a refused request looks like

Byte for byte:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 43
Content-Type: application/json
Cache-Control: no-store

{"error":"Too many requests","code":"RATE_LIMITED"}
```

`Retry-After` is delta-seconds (RFC 9110 §10.2.3), rounded up and never below 1,
and is the time left in the current window.

**No `Set-Cookie`, not even the CSRF one.** The limiter is the outermost
middleware — `RateLimiter`, then CSRF, then the auth middleware, which is the
order the reference uses and the core's adapters reproduce — so a refused request
reaches nothing that verifies a token, reads a store, compares a CSRF value or
distributes the auto-init cookie. A client whose very first request is refused
therefore has no `csrf-token` cookie yet. That is correct rather than an
oversight: a refused request is one the deployment did no work for.

**No `RateLimit-Limit`, `RateLimit-Remaining` or `RateLimit-Reset`**, on the
refusal or on a successful response. The obvious objection to those headers — that
they tell an attacker the limit — is weak on its own, since anyone willing to
spend requests finds the limit by reaching it. The decisive one is
`RateLimit-Remaining` on a **successful** response under an account-keyed
counter: it would be an oracle about somebody else's traffic, letting anyone who
can name `victim@example.com` read from a `200` whether that person has been
logging in. The headers would add a side channel the `429` does not have, in
exchange for something `Retry-After` already gives.

### 14.4 The window is fixed, and what that costs

The counter is a fixed window: the window index is part of the item's key, so
each window is a new item that starts at zero and there is nothing to reset.
Windows are aligned to the Unix epoch, not to a subject's first request.

**The boundary is a seam.** A subject can spend its whole budget in the last
instant of one window and its whole budget again in the first instant of the
next, so the true worst case over any sliding window of the same length is
**twice `max`** — 20 per minute on the defaults, not 10. This is accepted, not
overlooked. Closing it means a sliding window or a token bucket, which needs the
request history or a timestamp plus a fractional balance, which means a
read-modify-write on the login path forever; and a factor of two does not change
what a 10-per-minute limit does to a credential stuffing run. Size `max` for the
bound you want doubled.

The other consequence of a fixed window is the ceiling on a false positive: a
legitimate user who trips the limiter waits at most `windowSeconds`. That is why
60 is the default — long enough to be a real bound, short enough that being wrong
about someone costs them a minute.

### 14.5 What it costs per request, and what happens when the store is down

The limit lives in DynamoDB, in the same table as everything else
(`docs/spec/data-model.md` §1.5 row #61). One limited request is **one
conditional `UpdateItem`, so 1 WCU** — and that is true of a refused request too,
because DynamoDB bills a conditional write whose condition fails. Unlimited
routes cost nothing at all; the limiter does not look at them beyond a map
lookup.

Two things reduce that. A refused request does not increment the counter, so the
stored number is bounded by `max` however long a flood lasts. And each execution
environment keeps a small in-process pre-filter holding the same budget over the
same window, so once an environment has watched a subject exhaust its budget it
refuses locally and writes nothing — under a sustained flood only the first `max`
requests per environment per window cost a write.

**The in-process tier is a pre-filter, never the limit.** A Lambda execution
environment serves one request at a time and AWS runs as many as the arrival rate
demands, so an in-process counter alone would limit each environment separately
and the real ceiling would be `max` times a concurrency nobody chose. The shared
counter is the limit; the local tier only ever refuses what the shared counter
would have refused, because both hold the same budget over the same
epoch-aligned window.

**When the shared counter is unreachable, the limiter allows the request.** It
fails open, deliberately. The counter is in the same table as the user store, so
on this product "the limiter cannot count" and "the route cannot serve" are the
same event: every route in the default scope reads or writes that table
immediately after the limiter. Failing closed would refuse requests that were
going to fail anyway, turn a partial DynamoDB degradation into a total outage on
exactly the routes people need during one, and replace a `500` naming the store
with a `429` blaming the caller.

The cost of that choice is stated rather than hidden: during such a window the
only remaining bound is the in-process pre-filter, which is **per execution
environment**, so the effective ceiling is `max` per subject per window
multiplied by however many environments AWS is running. It is a floor, not the
limit. The degradation is logged once per cold start at `WARN` — once, not per
request, because a limiter that logged every failed write during a DynamoDB
incident would add its own load to the incident.

With `stores.driver: memory` there is no shared counter at all and the in-process
tier is the whole limiter. The cold-start log says so in as many words. That
driver is refused in production (RS-12), so this is a development posture and
never a deployed one.

### 14.6 Reading it from outside

You cannot see a limiter without tripping it, which is why the cold-start log is
where its resolved shape is written: `rate limiting is on` with `keyBy`, `max`,
`windowSeconds` and the full list of watched `METHOD /path` patterns, or `rate
limiting is off` with what that means. Two warnings are worth knowing: `rate
limiting is on but its scope is empty`, which is a document that enabled the
block and pointed it at nothing, and `rate limiting has no shared counter`, which
is the memory driver above.

The contract suite's `rate-limit` capability is **opt-in and off by default**,
for the reason a probe cannot be written any other way: discovering a limiter
costs the budget it protects, and a suite that exhausted a live one would flake
and would leave the deployment throttled for whoever called next. See
[test/contract/README.md](../test/contract/README.md).

## 15. `ui.*`, knob by knob

The hosted UI: everything under `GET <prefix>/ui` — the config document the
pages boot from, the server-rendered pages themselves, and the static assets
under them. It is the whole of the reference's `ui` router
(`src/router/ui.router.ts`), mounted where the reference mounts it
(`src/router/auth.router.ts:1640`), and it comes from the imported adapter:
nothing in this binary mounts a route under the api prefix.

The pages are the reference's own fourteen browser assets, vendored byte for
byte by `awesome-go-auth` and compiled into the binary. There is no bucket to
deploy them to, no second origin and no build step — which is the point of §15.3
below.

| Path | Type | Default | Env var |
|---|---|---|---|
| `ui.enabled` | boolean | `false` | `AWESOME_AUTH_UI_ENABLED` |
| `ui.headless` | boolean | `false` | `AWESOME_AUTH_UI_HEADLESS` |
| `ui.customCss` | string | none | — (file-only) |
| `ui.assetsDir` | string (directory) | none; the vendored assets | — (file-only) |
| `ui.uploadDir` | `s3://<bucket>[/<prefix>]` (a filesystem path loads and is reported by `unwiredKnobs`) | none, see §15.4 and §16.5 | `AWESOME_AUTH_UI_UPLOAD_DIR` |
| `ui.branding.siteName` | string | `Awesome Node Auth` | `AWESOME_AUTH_UI_SITE_NAME` |
| `ui.branding.primaryColor` | string | `#4a90d9` | `AWESOME_AUTH_UI_PRIMARY_COLOR` |
| `ui.branding.secondaryColor` | string | `#6c757d` | `AWESOME_AUTH_UI_SECONDARY_COLOR` |
| `ui.branding.logoUrl` | string | none | `AWESOME_AUTH_UI_LOGO_URL` |
| `ui.branding.bgColor` / `.bgImage` / `.cardBg` | string | none | `AWESOME_AUTH_UI_BG_COLOR`, `…_BG_IMAGE`, `…_CARD_BG` |

`ui.enabled` is one switch for two things, and the second is easy to miss: it
also changes the shape of **every emailed link**. With it on, a password-reset
mail points at `<siteUrl><prefix>/ui/reset-password?token=…`, the hosted page for
it; with it off, at `<siteUrl><prefix>/reset-password?token=…`, the API route
itself (`HTTPConfig.UILink`, the reference's `buildUiLink`,
`auth.router.ts:261-271`). Turning the UI off on a deployment whose users have
unspent reset links in their inbox invalidates the *destination* of those links,
not the tokens.

There is no `features` knob and there will not be one. The eight flags in the
config document — `register`, `magicLink`, `sms`, `google`, `github`,
`forgotPassword`, `verifyEmail`, `twoFactor` — are derived from what this
deployment is actually wired to do, so they cannot claim a flow it cannot
perform. `config-schema.md` §1.12 records that as a rule rather than an omission.

### 15.1 What the cold start tells you, and what the settings store now costs

`hosted UI mounted` names the mount, the asset source, the language, the site
name and whether the settings store is behind the branding. `hosted UI not
mounted` — the default — says that the whole subtree answers 404 and that
emailed links therefore point at the API routes.

The line worth reading twice is `the settings store is on the UI render path`.
**This is the first block whose surface reads the settings store per request.**
The core builds the config document by reading that store first (the reference's
own order, `ui.router.ts:99`) and then the template store for the `config` page's
translations — so with the UI on and both stores enabled, **every SSR page render
and every `GET <prefix>/ui/config` is two DynamoDB reads**. Before this, the
settings store was read once at cold start by the seed (§11) and once per
`POST <prefix>/2fa/disable`.

And a settings store that fails does not fail the request. The core catches it
and serves the reference's fallback document — default branding, English, no
translations, and a **shorter** `features` object carrying three of the eight
flags, which is upstream's bug reproduced rather than fixed. A client cannot tell
that from success. So an unreachable store degrades every page of the hosted UI
to the reference's default look, silently; the cold-start line is the notice you
get in advance.

One thing that interaction does *not* change: what §11's seed writes.
`runtimeSettings` has no `ui` member, so the stored branding an administrator
will eventually save is written by the admin surface and by nothing in this
build. Until then the store's `ui` block is absent on every read and the branding
falls straight through to `ui.branding.*`.

### 15.2 `ui.headless` serves no HTML at all

Headless is a different product, not a degraded one. With it on, the router
serves the config document and the static assets and **no page** — every page
path 404s (`ui.router.ts:172-183`; the return is the behaviour, and the uploaded
asset mounts are on the far side of it, so they are not mounted either).

That is the posture for a hosting SPA: your application provides its own login
UI, loads `<prefix>/ui/auth.js` from this origin, and reads `headless: true` out
of the config document to stop redirecting to a login page that is not there. It
is the right answer when you already have a design system and the wrong one if
you wanted the built-in pages, and the two are indistinguishable from a status
code — which is why the cold start says which it is.

### 15.3 What a hosting page has to allow, and what the pages load

There is no `Content-Security-Policy` on these responses, and that is not an
oversight — the reference sets none, and a header this port invented would be a
deviation on a surface whose whole purpose is to be the family's page. What
matters instead is what the pages *do*, because that is what a hosting
application's own policy has to permit:

- **An inline `<script>`, always.** The SSR injection writes
  `window.__AUTH_CONFIG__ = {…}` into the document (`ui.router.ts:273`) so the
  page boots without waiting for a fetch. A policy with no `script-src
  'unsafe-inline'`, and no nonce, breaks every page.
- **An inline `<style>`, always, twice.** The branding variables go into a
  `:root` block ahead of any stylesheet, which is what prevents a flash of
  unstyled content, and the readiness splash brings its own.
- **`ui.customCss` is injected unescaped**, in a `<style>` of its own
  (`ui.router.ts:216`). It is stylesheet source and there is nothing to escape it
  into; a `</style>` inside it closes the block, here exactly as there. It is
  readable only from the static configuration — no settings store can reach it —
  so the string is always your own code.
- **`ui.branding.logoUrl` is written into `src="…"` unescaped**, which is the
  reference's sink reproduced. A value containing a double quote escapes the
  attribute. Today that value can only come from this document or from a settings
  store nothing in this build writes; the core names it explicitly so that the
  admin surface has to decide about it rather than inherit it.
- **Everything else is same-origin.** The assets are served from
  `<prefix>/ui/…` by this deployment. No CDN, no external font, nothing to
  allowlist — which is the opposite of the documentation surface (§12.3) and
  worth the contrast.

The injected object itself is serialised with Go's default escaping, so `<`, `>`
and `&` leave as `<`, `>` and `&`. The bytes differ from
`JSON.stringify`'s and the parsed value does not; it is the upstream deviation
`ui-ssr-config-json-is-html-escaped` ([deviations.md](deviations.md)), and it is
the one place the port is *stricter* than the reference — a `</script>` inside a
branding string cannot end the block.

**Headless and a hosting SPA.** If your application serves its own pages, none of
the above applies to it: it loads `auth.js` from this origin and writes its own
markup, so its CSP is its own. What it does need from this origin is the config
document, which is a plain `GET` with no credential, and the cookies the auth
routes set — which means the SPA and this deployment want to be the same origin,
or the cookies want a shared parent domain and `cookies.sameSite` set
accordingly. `infra/sam/template.yaml`'s `EnableCloudFront` exists for exactly
that: one hostname in front of both.

### 15.4 `ui.assetsDir`, and `ui.uploadDir` which names an S3 location

**`ui.assetsDir`** replaces the built-in pages with your own. It is file-only —
a path inside the deployment artifact, the same position `email.templatesDir` is
in — because a Lambda's only readable filesystem is the package it was deployed
with.

It is all-or-nothing. The core takes a supplied asset set at its word and never
falls back to the vendored one, on the grounds that a half-replaced UI is worse
than a missing one, so a page your directory lacks is a 404 rather than the
built-in page. A directory that is not there, or that holds none of the three
pages the handler falls back to — `login.html`, `index.html`, `index.csr.html`,
tried in that order — **refuses the deployment at cold start**, naming the three.
That refusal exists because the alternative is a stack that 404s every page while
every health check passes.

**`ui.uploadDir` names an S3 location on this product, `s3://<bucket>[/<prefix>]`,
and is honoured as one.** It is the reference's single upload-location knob —
the directory its admin router writes into and its UI router serves from — and
`config-schema.md` §1.12 recorded that the serverless target would be S3. With an
S3 location set, one `auth.UploadStore` is built over that bucket and prefix
(`internal/integration/aws/s3_uploads.go`) and handed to the core; the console's
four upload routes write through it, and `GET <prefix>/ui/assets/logo/*` and
`GET <prefix>/ui/assets/uploads/*` serve the same objects back from it, through
the core's own `UploadFS` composition, with `UIOptions.Uploads` left nil. §16.5
carries the knob, the bucket the stack creates for it and what each request
costs. The former deviation `ui-uploaded-assets-are-not-served` is retired and
indexed under "Retired" in [deviations.md](deviations.md).

**A plain path is accepted and honoured by nothing**, and is reported at cold
start as a knob this runtime cannot act on, with the `s3://` form as the remedy.
`/var/task` is read-only and `/tmp` is per execution environment, so a directory
would hold a logo for one cold start and lose it by the next; the value is
accepted rather than refused so a document written for another port in the
family still loads here. With no location, or a path, the two asset paths answer
404 — the reference's own behaviour with `uploadDir` unset — and a logo is set
with `ui.branding.logoUrl`, which the SSR injection writes into every page.

### 15.5 `ui.enabled` is safe to turn on

**The caveat this section used to carry is closed.** It said to leave
`ui.enabled` off on a deployed stack because the vendored assets are the
reference's complete set — `admin.js` and `admin.css` among them — and the admin
dashboard would load and then fail against `/admin/*` routes this build did not
mount. Those routes are mounted now, from the `admin` block (§16), so a
deployment that turns the UI on gets the auth pages *and* a console that works,
under whichever access policy the document names.

The other half of the old caveat turned out not to exist. The vendored auth pages
and `auth.js` call `${apiPrefix}/…` and nothing else, and `admin.js` calls
`<admin>/…` and nothing else: nothing in the fourteen vendored assets references
a `/tools/*` route (`awesome-go-auth/ui/upstream/assets`, grepped rather than
assumed). So `ui.enabled` waits on nothing in the `tools` block; the hosted UI is
complete with the admin surface alone.

## 16. `admin.*`, knob by knob

The admin console: the reference's `createAdminRouter`
(`src/router/admin.router.ts`), mounted by the imported adapter at
`admin.basePath` as a **sibling** of the api prefix — the reference's own layout,
where the host mounts the admin router beside the auth router and tells it where
the auth router lives (`admin.router.ts:152-157`) — and guarded by the access
policy the document names. Everything under it comes from the adapter; nothing
in this binary adds a route there. `cmd/auth/admin.go` builds the value and
argues every field; this section is the same map from the operator's side.

| Path | Type | Default | Env var |
|---|---|---|---|
| `admin.enabled` | boolean | `false` | `AWESOME_AUTH_ADMIN_ENABLED` |
| `admin.accessPolicy` | `is-admin-flag` \| `open` \| `rbac:<role>` \| `permission:<perm>` \| `first-user` (parses, **refused at start**, RS-17) | unset | `AWESOME_AUTH_ADMIN_ACCESS_POLICY` |
| `admin.bootstrapSecret` | secret | unset | `AWESOME_AUTH_ADMIN_BOOTSTRAP_SECRET` (+ `_SECRETSMANAGER` / `_SSM_PARAMETER`) |
| `admin.rootUser.email` | email | unset | `AWESOME_AUTH_ADMIN_ROOT_EMAIL` |
| `admin.rootUser.passwordHash` | secret, a bcrypt hash | unset | `AWESOME_AUTH_ADMIN_ROOT_PASSWORD_HASH` (+ `_SECRETSMANAGER` / `_SSM_PARAMETER`) |
| `admin.cookiePrefix` | string | unset | `AWESOME_AUTH_ADMIN_COOKIE_PREFIX` |
| `admin.loginPath` | absolute path or URL | unset | `AWESOME_AUTH_ADMIN_LOGIN_PATH` |
| `admin.basePath` | absolute path | `/admin` | `AWESOME_AUTH_ADMIN_BASE_PATH` |
| `admin.sessionTtl` | duration | `24h` — **reported, not honoured** (§16.8) | `AWESOME_AUTH_ADMIN_SESSION_TTL` |
| `admin.upload.maxFileSizeMb` | integer 1–50 | `5` — **reported, not honoured** (§16.8) | `AWESOME_AUTH_ADMIN_UPLOAD_MAX_FILE_SIZE_MB` |

**`admin.enabled` alone mounts nothing.** The core mounts the console only when
it is enabled *and* an access decision exists (`HTTPConfig.AdminMounted`), and
refuses to serve the reference's third arm — enabled, no policy, no secret, a
stderr warning and every route open (`admin.router.ts:530-536`) — which is the
upstream deviation `admin-console-requires-an-explicit-policy`. The product
refuses the same document one layer earlier, at load, with rule RS-6. The two
agree, and the effect is that no deployment of this product can come up serving
an unguarded console by omission; the open console is one named policy away, and
the name is `open`.

### 16.1 The four policies, and what each one grants

The guard runs on every route under the mount except the two documentation
routes (§16.3) and the two static assets, and it decides on every request — the
login route establishes *who* the caller is, and the guard decides *whether that
person may use the console* the next time they call. A user the policy will
refuse therefore logs in successfully and is answered `403 {"error":"Forbidden"}`
by the very next request, exactly as in the reference.

- **`open`** grants every request: no token is read, no store is consulted, no
  principal is established. It is the reference's own default and its own
  advice for it — "use only behind a VPN or IP allow-list" (`admin.router.ts:29`).
  The contract suite reports a console that answers a bare `GET <admin>/api/ping`
  with 200 as a fault, in as many words. **Refused at start beside
  `twoFactor.required`** (RS-20): a console that asks for no credential cannot
  be one that asks for a second factor.
- **`first-user`** is **refused at start on every driver** (RS-17), and the
  schema keeps the spelling only so a document written for another port parses
  here and meets the refusal rather than a schema error. The reference grants
  "the first registered user", meaning whoever `listUsers(1, 0)` returns first
  (`admin.router.ts:372-374`), and that is the first registered user only under
  monotonic ids. On this product ids are 128 random bits (the core's `newID`),
  the listers order by id — `(tenant, id)` ascending on the DynamoDB driver —
  and so the policy would admit **whoever holds the lowest random id**, which
  changes hands every time a later registrant draws a lower one: with one
  existing account a single `POST <prefix>/register` takes the console with
  probability one half, and the register route is public. RS-10 still refuses
  the policy on a driver that cannot enumerate users at all. The way in is the
  root user (§16.2) and `is-admin-flag`. Registered as
  `admin-first-user-policy-is-refused`; it retires the day the core's listing
  is creation-ordered or its ids are monotonic.
- **`is-admin-flag`** grants a user whose `isAdmin` flag is set, and reads
  nothing else — not `role`, not RBAC. Nobody is flagged on day one; the
  console's own `POST <admin>/users/{id}/promote` with `{"method":"flag"}` sets
  it, which is what the root user (§16.2) exists to reach. The DynamoDB store
  gained the writer for this flag with this block; before it, the policy admitted
  exactly the users somebody had flagged by editing the table.
- **`rbac:<role>`** and **`permission:<perm>`** are this product's sugar over the
  reference's custom-predicate arm (`admin.router.ts:41`, `:376`). The first
  grants a user holding `<role>` in their own tenant (`GetRolesForUser(user.id,
  user.tenantId)` contains it); the second grants a user holding `<perm>` through
  any of their roles (`UserHasPermission`). Both need `stores.enable.rbac`, which
  the loader requires beside them. **A store error is a denial, never a 500**:
  the reference wraps the whole evaluation in a `try/catch` whose catch sets
  `granted = false` (`:378-380`), the core keeps that on its predicate seam, and
  a console whose role store is unreachable answers 403 to everyone rather than
  failing open. The tenant is the user's own because a role is a tenant-scoped
  assignment in the store's vocabulary; a single-tenant deployment passes `""`.

A predicate that cannot reach its store is the one case where "denial" is the
product's decision rather than the reference's transcription, and it is the same
direction the rate limiter's fail-open argument runs in reverse: a guard that
fails open is not a guard.

### 16.2 How you get in: two credentials, one secret, and the fix you inherit

The guard reads a bearer token, then a cookie, and accepts exactly two kinds:

- **an ordinary access token** minted by `POST <prefix>/login` — cookie or
  bearer — for a user the policy admits. This is why there is no
  `admin.jwtSecret` knob. The core's `AdminOptions.JWTSecret` is left empty, which
  it reads as `security.jwt.accessTokenSecret`; that is what the reference's
  "must match `AuthConfig.accessTokenSecret`" (`admin.router.ts:70-78`) asks a
  host to arrange by hand, what `config-schema.md` §1.13 folded into RS-7, and
  the arrangement under which a session on the auth router opens the console.
- **an admin token** minted by `POST <admin>/login`, which accepts three things
  in order: the root user, the bootstrap secret, and an ordinary user's
  email and password looked up in the empty tenant (`admin.router.ts:552-573`).
  The route is JSON, sits outside the auth router's CSRF chain, and sets the
  session under the **same cookie name as the auth access token**, which is the
  reference's deliberate arrangement and has the reference's consequence:
  logging into the console replaces the browser's auth session cookie until the
  next `/refresh`.

**The console's own login does not enforce the second factor.** Its third arm
is a password check and nothing else: no TOTP or SMS step, no look at the
account's enrolment, no look at the settings store's `require2FA`. An account
that `POST <prefix>/login` challenges is signed into the console by
`POST <admin>/login` on its password alone, with a 24-hour admin token, and
the policy then judges that token like any other. That is the reference's
behaviour, the core reproduces it, and this binary cannot close it without a
route it may not add — so it is registered
(`admin-login-skips-the-second-factor`, pinned by
`TestAdminLoginSkipsTheSecondFactor`) and mitigated two ways. The route is
**rate limited** under the same `rateLimit` block as the auth login (§16.7);
before this it was an unlimited password oracle for every user in the empty
tenant and, for the bootstrap secret, a constant-time compare with no bcrypt
cost per guess. And **`admin.loginPath`, pointed at the hosted login**
(`<prefix>/ui/login`), sends a browser through the flow that does enforce the
second factor: the ordinary access token it ends with is the first credential
above, and the guard judges it. A deployment that requires 2FA sets it.

**Under `twoFactor.required` the console's login is not served.**
`POST <admin>/login` answers the router's `404`, the second credential above
stops existing, and the console admits the first alone — a session from
`POST <prefix>/login` that proved the factor — plus machine access (§16.9). The
root user and the bootstrap secret, which sign in nowhere else, are refused at
start beside the policy (RS-20), and so are a bootstrap secret standing as the
console's whole guard without an access policy and the `open` policy, which
asks for no credential at all. §7.1 has the whole table.

That leaves the first administrator of an `is-admin-flag` console to be flagged
without the root user, and there are three ways: a machine principal (§16.9)
calls `POST <admin>/users/{id}/promote` with `{"method":"flag"}` — the org
realm's own path; a provisioning tool writes the flag through the store, as it
writes the account and its factor; or the realm is bootstrapped before the
policy — deployed once with the root user and without `twoFactor.required`,
the first administrator flagged and enrolled, then redeployed with the policy
and without the root user, rotating the access-token secret so the root user's
console token dies with it.

**Neither credential is revocable through the session store.** The guard
verifies signature, `typ`, issuer and expiry and never consults the store, so
`sessions.checkOn: allcalls` does not reach the console: an access token whose
session was revoked or logged out stays an admin credential until it expires,
and the admin token — a `sid`-less JWT — lives its 24 hours whatever happens to
the account. `POST <admin>/logout` only clears the cookie. The one kill switch
is rotating `security.jwt.accessTokenSecret`, which ends every session in the
deployment. And there is no route on either line that *clears* an `isAdmin`
flag: demoting an administrator is a table edit
(`internal/store/dynamodb/user_flags.go`).

**What the shared secret does not do here.** In the reference a bare
`jwt.verify` over that secret makes *every* token the secret signs an admin
credential — a refresh token, and the typed step-up token a user holds after a
password and before a second factor, so the console can be entered without the
second factor the deployment requires by presenting the wrong kind of token.
The core types the admin token and accepts only `typ:"admin"` and
`typ:"access"`, honouring `isRoot` only on the first: the upstream deviation
`admin-guard-accepts-only-typed-session-tokens`. This product inherits that fix
by construction, because it never signs a token with anything but the core, and
it is why a different `JWTSecret` would be a loss and not a hardening — it would
sever the first credential without buying back anything the second lacks. It
closes the typed-token hole and nothing else: the paragraph two above is the
route where the factor is skipped by never being asked.

**The root user** (`admin.rootUser.email` and `.passwordHash`) is a credential
that lives in configuration rather than in the user table, for "environments
without local users": compared by exact email at `POST <admin>/login`, verified
against a **bcrypt hash** that is a secret reference and never sits in the
document, and minting a token that carries `isRoot` — the one claim that skips
the store lookup and the policy alike. It is the most privileged credential the
console has and is as strong as the hash and the access-token secret together.
An email with no resolvable hash **refuses the cold start**: it would be a login
form that is served and always answers "Invalid credentials", which is the
silent shape this product refuses everywhere else. A value that is not a bcrypt
hash is refused for the same reason. Hash the password yourself with a tool
that prompts for it — `htpasswd -nBC 12 x | cut -d: -f2`, never the `-b` form,
which puts the root administrator's password on the command line and so in
shell history and the process list — and store the hash.

**The bootstrap secret** (`admin.bootstrapSecret`) is the reference's deprecated
`adminSecret`, kept because the reference keeps it and because it is an honest
bootstrap. With no policy it is the legacy guard — a bearer token compared
against the `Authorization` header, 401 absent and 403 wrong — and the shell is
served unguarded with the SPA holding the secret in `sessionStorage`. Beside a
policy it is also a *password* the login route accepts for the empty email or
the literal `admin`, minting an `isRoot` token — compared in constant time with
no bcrypt cost per guess, which is why RS-6 refuses one shorter than 32
characters (the HS256 floor) and why the login is rate limited. Prefer a policy
and a root user.

**The console has no CSRF check, and `SameSite` is its whole defence.** The
vendored SPA posts to `<admin>/login` as JSON with no CSRF header, so a
double-submit check would refuse every login it makes; the guard accepts the
ordinary access-token cookie; and the promote handler decodes its body loosely
with no `Content-Type` check. What keeps a cross-site `<form method=POST>` from
reaching `POST <admin>/users/{id}/promote` is the `SameSite` attribute on the
cookie — `lax`, the reference's own default and this product's. RS-18 therefore
**refuses the console beside `cookies.sameSite: none`**, and the SAM Rule
`AdminConsoleNeedsSameSiteCookies` refuses the same pair at changeset time. The
product's CORS layer is kept off the admin mount for the same reason the
reference never puts one there (`cmd/auth/app.go`, `corsExemptMounts`), and
off a tools mount beside the api prefix by the same test (§17.6).

**`admin.cookiePrefix`, and the empty string.** The core's field is a `*string`
because the reference distinguishes an explicit empty prefix — the bare name
`accessToken` — from no prefix at all, which derives the name from the cookie
options on the way out and tries `__Host-accessToken`, `__Secure-accessToken`
and `accessToken` in that order on the way in. The product schema is a plain
string and cannot spell the difference, so this build decides it: **empty is
unset.** The name is then derived from `cookies.secure`, `cookies.path` and
`cookies.domain` exactly as the auth routes derive theirs, which keeps the admin
cookie and the session cookies from disagreeing about the deployment — and the
one deployment where the bare name is *wanted*, a non-`Secure` one, is the one
where derivation already yields it. An explicit `""` has no use case the
derivation does not cover and is not expressible. A non-empty value is an
explicit override, as there. The `Secure` flag comes from `cookies.secure` and
never from `X-Forwarded-Proto` (`admin-cookie-secure-flag-is-configured-not-forwarded`).

**`admin.loginPath`** redirects an unauthenticated *browser* — a GET that
accepts `text/html` — to `<loginPath>?redirect=<admin path>` instead of serving
the built-in form. It is emitted as given; the redirect parameter is the
router's own mount and never anything read off the request.

### 16.3 The unauthenticated GET, narrowed, and the documentation pair

In the reference an unauthenticated GET carrying `Accept: text/html` is let
through to *every* guarded route when no `loginPath` is configured
(`admin.router.ts:318-325`): `curl -H 'Accept: text/html' <admin>/api/users`
reads the user table with no credential, because the handler behind the guard
never looks at the marker. The core lets that branch reach exactly one route —
the HTML shell, whose whole job in that state is to render the login form with
every feature flag emptied — and answers 401 everywhere else
(`admin-unauthenticated-get-serves-only-the-login-form`). This product inherits
it; the narrowed branch — an HTML `GET` of a guarded route answering 401 — is
pinned in `cmd/auth/admin_test.go` `TestAdminConsoleIsMountedGuardedAndServed`
and in the core's own tests, not in the contract suite, whose every anonymous
guarded request carries `Accept: application/json` and so exercises the branch
the reference answers 401 on too.

**The console's own documentation pair** — `GET <admin>/api/openapi.json` and
`GET <admin>/api/docs` — follows `docs.swagger` exactly as the auth router's pair
does (§12): `true`, `false`, or `auto`, which is on outside production and off in
it, resolved by the same function so the two pairs cannot disagree. There is one
thing to weigh before leaving it on that the auth router's pair does not carry:
**these two are the only routes under `<admin>/api` the reference registers with
no guard** (`admin.router.ts:1499`, `:1517`), so an anonymous caller reads the
whole documented admin surface — every path, every body — and, because the
document's path items follow the configured stores, learns which optional
features this deployment wired. The core reproduces the asymmetry rather than
tidying it away and says why (`AdminOptions.Docs`); the product adds the same
`Content-Security-Policy` the auth router's page gets, because the console's
Swagger page is the same HTML loading the same unpinned CDN bundle onto the same
origin (`docs-page-carries-a-content-security-policy`). The cold-start log warns
when the pair is mounted.

### 16.4 The stores behind the tabs

The console draws a tab for each store it was handed, and hands nothing it was
not: the `admin` slot of `coreOptionSets` passes the five stores the core takes
by name, each behind its `stores.enable` flag (§4.1), and the feature object
`GET <admin>/api/ping` answers with — the same object the shell injects — says
which are on. `sessions`, `templates` and `control` follow the session,
template and settings stores other blocks handed over; `twoFAPolicy` needs a
user lister and the 2FA-policy writer, both of which the DynamoDB store has now;
`linkedAccounts` follows the OAuth block; `upload` follows §16.5.

The DynamoDB store implements all of them (D6) and the memory driver carries the
core's own in-memory implementations, so the same document draws the same tabs
on both — with the memory driver's usual caveat that every store is per
execution environment, so a role assigned through one cold start is unknown to
the next. RS-12 already refuses that driver in production.

**The detail route spans tenants as the listing does — on DynamoDB, once the
table is swept.** `GET <admin>/api/users` lists every user in every tenant,
because `AdminUserStore.ListUsers` reads `""` as a wildcard. Since the `v0.12.0`
pin the detail route beside it, `GET <admin>/api/users/{id}`, resolves the id
through `auth.UserLookupStore` — by id alone, across every tenant, which is the
reference's `findById(id)` (`admin.router.ts:789-800`) — and both drivers
implement it: the memory driver through the core's `MemoryUserStore`, the
DynamoDB store through a by-id pointer item that every registration writes
(`internal/store/dynamodb/user_lookup.go`, data-model §1.1 #3b). On a table
written before that pin, a profile has no pointer until `migrate
backfill-users` gives it one (§16.6); until then the route finds the users
under the empty tenant — every account this binary registers, since it never
turns the store's multi-tenant mode on — and answers `404 User not found` for a
user `migrate cognito --tenant` imported under another, which is what it did
before. The product register's `admin-user-detail-is-single-tenant` is retired
(`docs/deviations.md` §1.1).

Since the `v0.14.0` pin the two console writes that address a user by id
resolve the tenant the same way, which is the core's
`admin-user-detail-spans-tenants-only-through-a-lookup-store`: `DELETE
<admin>/api/users/{id}` and `POST <admin>/users/{id}/promote` with
`{"method":"flag"}` look the id up through `auth.UserLookupStore` first and
write the row in whichever tenant holds it. Through the `v0.13.0` pin both
passed `""`, found no row for a user stored under a tenant and answered `500
{"error":"Internal server error"}`. **This widens what an administrator can
write**: a policy that admits per-tenant administrators — `is-admin-flag` set on
a tenant's own row, or an `rbac:<role>` held in one tenant — now lets them
delete and promote users in every tenant, as it already let them read every
tenant's users. Check that this is what your policy means before upgrading. An
id no tenant holds is written under `""` as before, so an unknown id answers
what it always answered. The other user-scoped writes still pass `""`, and `GET
<admin>/api/users/{id}/roles` reads the empty tenant on purpose: there the
tenant is the scope of a role *assignment*, and the console assigns in the empty
scope. And an id the store holds under two tenants — possible only on a table
written before the pin — is a `404` rather than either account once `migrate
backfill-users` has found and marked it, until an operator resolves it
(§16.6). Before that sweep the store cannot see the second record without a
`Scan`, so the route can show either one: the empty tenant's, as `v0.11.0`
did, or the one a registration after the pin pointed.

### 16.5 Uploads: `ui.uploadDir` as an S3 location, and what a logo costs

The console's file picker — `POST <admin>/api/upload/logo`, `/bg-image`,
`GET /api/upload/files`, `DELETE /api/upload/{name}` — is registered only when
an upload store is configured, and the store is built from `ui.uploadDir`
spelled as `s3://<bucket>[/<prefix>]` (§15.4). The stack creates such a bucket
with `EnableAdminUploads=true`: private, SSE-S3 encrypted, every public-access
block on, ACLs disabled, a bucket policy that refuses any request not made over
TLS, and the function granted exactly the store's five calls: the object calls on
the `uploads/` prefix and `s3:ListBucket` on the bucket itself, with **no
`s3:prefix` condition** — deliberately, because S3 answers a `GetObject` or
`HeadObject` for an absent key with 404 only to a caller that holds
`s3:ListBucket` for that request and with 403 to everyone else, and a listing
grant conditioned on a prefix does not apply to a `GetObject`, which carries no
prefix. The store reads a 403 as the failure it is and never as "not found", so
a conditioned grant would turn every missing logo into a 500
(`s3_uploads.go` `isS3NotFound`, `TestS3AccessDeniedIsAFailureNotAMiss`).
Nothing else in S3 (`infra/sam/README.md`, "Admin console"). The objects are
served to browsers by
the function under `<prefix>/ui/assets/uploads/<name>` — the URL the upload
routes answer with, derived from the mount
(`admin-upload-base-url-is-derived-from-the-mount`) — and by nothing else; the
bucket has no website configuration and no public read.

What it costs, in the shape §14.5 uses: **one `PutObject` per upload, one
`ListObjectsV2` per files listing, one `HeadObject` plus one `DeleteObject` per
delete, and one `GetObject` per page view that fetches the logo — misses
included**, because a miss is a `GetObject` that answers 404. Storage is
~USD 0.023 per GB-month, cents for a handful of images; requests are
~USD 0.0004 per thousand `GET`s. [cost-model.md §2.6](cost-model.md) carries the
arithmetic. Every stored object records its `Content-Type` from the key's
extension at write time, because an S3 object stored without one is served as
`binary/octet-stream` forever after and no browser paints a logo under that type.

**Every response under the two asset paths carries a header the reference does
not send**: `Content-Security-Policy: default-src 'none'; style-src
'unsafe-inline'; sandbox` and `X-Content-Type-Options: nosniff`. The reference's
upload filter admits `.svg` by name, and an SVG is a document that may carry
script; served same-origin it would run with the auth cookies, on the origin
where the CSRF cookie is JavaScript-readable and the admin API has no CSRF
layer. The core names the trade and hands it to the host; this product takes
the header rather than dropping `svg`, because a console that offers it would
break. `sandbox` makes a top-level SVG an opaque-origin document with scripts
off, and `nosniff` keeps a `logo.png` that holds HTML from being sniffed into
one. Registered as `uploaded-assets-carry-a-content-security-policy`; with no
store both paths answer 404 with no header, as the reference does.

**The size bound.** The core refuses a file over `UploadMaxBytes` — a constant
carrying the reference's multer limit of 5 MiB — with its own 413
`{"error":"File too large"}`, and `admin.upload.maxFileSizeMb` reaches it only
when it says 5 (§16.8). **That bound is not the one a client meets here.** A
multipart body reaches this function base64-encoded inside a synchronous
invocation event, and the event is capped at 6 MB, so a file past roughly
**4.4 MiB** never reaches the core: API Gateway refuses it with its own 413 and
its own body, `{"message":"Request Entity Too Large"}`, not the admin envelope.
Between 4.4 and 5 MiB the reference accepts and this product does not; above
5 MiB both refuse, with different bodies. The effective ceiling is the
platform's, the knob-gap text for `admin.upload.maxFileSizeMb` says so, and a
deployment that needs larger logos puts them in the bucket by another route.

### 16.6 The backfill you owe before the users tab is right

`GET <admin>/api/users` reads `AdminUserStore.ListUsers`, which on the DynamoDB
driver is a Query over a **sparse** index — a constant partition key and a
`<tenant>#<id>` sort key that `CreateUser` has written since the D6 release, and
nothing before it wrote at all. A profile written earlier is found by every
other route and is invisible to exactly this one: the users tab under-reports,
and the failure does not look like one from outside. (The `first-user` policy
read the same index and would have been wrong here for a second reason; RS-17
refuses it, §16.1.) D6 declared the debt; this block ships the job that pays it:

```sh
./scripts/toolchain.sh go run ./cmd/migrate backfill-users \
  --table <stores.connection.tableName> --region <region> --profile <yours> [--dry-run]
```

One page per iteration, resumable from the key an interrupted run prints
(`--start-key`), idempotent — a swept table matches nothing and writes nothing —
and safe while the table is serving, because every write it makes is
conditional. The index half's is an `UpdateItem` naming the two index
attributes and guarded by `attribute_exists(PK) AND
attribute_not_exists(GSI1PK)`: a profile registered or deleted mid-sweep is
skipped, never overwritten and never resurrected. The pointer half's are
transactions with arguments of their own, below. It is an
operator command and not something the function does because it is a `Scan`,
which the execution role deliberately does not grant. **Run it once against a
table that predates D6 before turning `admin.enabled` on there**; the cold-start
log says so whenever the console mounts on the DynamoDB driver, because it is
the only place this deployment can.

**The same sweep pays the `v0.12.0` debt: the by-id pointer.** The detail route
reads `auth.UserLookupStore`, which this store serves from an item keyed on the
user id alone, `UID#<id>`, naming the tenant the profile lives under (§16.4).
Every registration since the pin writes it in the profile's own transaction; a
profile written before has none, so on an older table the detail route finds
only the empty tenant's users — what it did before the pin, and every user on a
table this binary filled itself. The sweep writes the missing pointers in the
same pass, each one in one transaction with a stamp on the profile
(`uidPointer`) that is what makes a swept table match nothing, guarded by the
profile still existing and by the id still being free: a profile deleted
mid-sweep gets no pointer, and a pointer written meanwhile is read again rather
than overwritten. It reads one small item per unpointed profile, strongly
consistent (1 RRU), and writes a two-item transaction for each (4 WCU), once:
about USD 0.53 per hundred thousand users (`docs/cost-model.md`).

**Upgrading a table written before the `v0.12.0` pin:** deploy the release,
wait until no instance of the previous one is serving — a profile the old code
registers mid-rollout gets no pointer — and run the command above once more
against the table. A dry run lists what it would point (`would point <id>`).
Nothing else changes for a single-tenant deployment, and nothing breaks if the
sweep is never run there: the empty tenant is where its users already are.

**What an older binary does to a pointed table**, during the rollout or at any
time after rolling back to a release from before the pin: its `DeleteUser`
removes the profile and not the pointer, which leaves a `UID#<id>` item naming
nothing — the detail route rightly answers `404` for it, but the id is refused
to every other tenant and the sweep, which scans profiles, never sees it; and
its `CreateUser` does not read the pointer, so it can register an id a pointer
already gives another tenant, which the detail route then resolves to the
pointed record until the next sweep marks the pair. Both matter only to a
host- or import-supplied id — the core mints 128 random bits, so a fresh
registration never repeats one — and neither heals itself. Keep the rollout
short, prefer rolling forward to rolling back, and after any window in which
an older binary served, run the sweep again and, if ids are ever supplied from
outside, look for stray pointers: `_t = "userid"` items whose
`USER#<tenantId>#<userId>` / `PROFILE` is missing, deleted by hand. Nothing in
this release sweeps for them.

**An id under two tenants is a conflict, and the one outcome that needs you.**
Nothing refused one id under two tenants before the pin — the core mints random
128-bit ids, so it takes a host- or import-supplied id to produce one — and the
interface forbids answering either record. So the sweep does not overwrite a
pointer that names another tenant: it marks it ambiguous, the detail route
answers `404` for that id, registering it again is refused, and every later run
lists both halves on stderr as `CONFLICT user id <id>: …` under **NEED
ATTENTION**. To resolve one: decide which account keeps the id, delete the other
(deleting it leaves the mark in place, on purpose — the store cannot know the
survivor is the right one), delete the item `PK=UID#<id>`, `SK=UID` by hand,
and run the sweep again, which points the id at the survivor.

How to delete the other depends on its tenant, because the console's delete
passes the empty tenant (§16.4) and the detail route answers `404` for both
halves while the mark is set. The half under `""` the console's `DELETE
<admin>/api/users/{id}` removes. A half under any other tenant it cannot reach:
either the user deletes it with their own session, `DELETE <prefix>/account`
with that account's access token, which runs the store's whole `DeleteUser`
under the account's own tenant, or you delete it by hand — every item of the
partition `USER#<tenant>#<id>` (the `PROFILE` last), the `EMAIL#<tenant>#<email>`
/ `EMAIL` item, and the membership `TENANT#<tenant>` / `MEMBER#<id>`. A hand
delete leaves the account's sessions, which cannot refresh once the profile is
gone and expire, and its OAuth links (`OAUTH#<provider>#<providerId>` and
`LINKID#<linkId>`), which do not expire and keep that provider identity from
signing up again until they are deleted too; the account route has none of
these leftovers, which is why it is the better of the two.

### 16.7 The promote route's own limiter, and the login's

The core's `AdminOptions.RateLimiter` is a second limiter slot, separate from the
auth router's, spread onto **exactly one route**: `POST <admin>/users/{id}/promote`,
the route that changes who is an administrator. The admin login is not in that
slot on either line (`admin-promote-route-comes-from-the-development-line`), and
the reference leaves it unlimited; this product does not. **`POST <admin>/login`
is limited by a middleware over the mount** (`cmd/auth/ratelimit.go`,
`newAdminLoginLimiter`) — the core's own comment says a host that wants one
wraps the handler the adapter mounts, and a middleware matching one route adds
no route — on the same `rateLimit.max` and `rateLimit.windowSeconds`, the same
switch, the same counter and the same `keyBy` rule as `POST <prefix>/login`: the
body's normalised email under `email`, the client address under `ip` and
whenever the body names none (the bootstrap arm's empty email). The email is
read the way the login reads it (§14.2), including where the login carries on
past a member of the wrong type. Its counter
scope is its own, so the console's login cannot spend a user's budget on the
auth router or the other way round. §16.2 says why the route needed one.
The reference's default for the promote slot is nil — an empty middleware list — and this product
fills the slot anyway, under the rule that fills the auth router's (§14): with
`rateLimit.enabled` on, the promote route shares `rateLimit.max` and
`rateLimit.windowSeconds`, runs its limiter *ahead of the guard* so an
over-budget caller is refused before a token is verified or a policy evaluated,
and is keyed by the **client address under either `keyBy`** — its body names how
to promote and its path names the person being promoted, and neither is a
subject a caller should be able to mint budgets with. The refusal is the same
429 §14.3 describes, and the register entry `rate-limited-routes-answer-429`
names the route. With `rateLimit.enabled: false` the slot is nil, which is the
reference exactly.

### 16.8 What the cold start tells you, and the two knobs it reports

`admin console mounted` names the mount, the policy and what it grants, which
credentials the guard accepts (and that the console's login skips the second
factor and that neither credential is revocable), whether a root user and a
bootstrap secret are configured (`bootstrapSecretConfigured`, a boolean — the
value itself is never logged), and whether the documentation pair is on — with
a `Warn` for the pair, a `Warn` naming the backfill on the DynamoDB driver, and
the whole line at `Warn` rather than `Info` under the `open` policy, which the
loader also warns about. `admin console not mounted` says why: the block is
off, or (for a document that bypassed the loader) it is on with no access
decision. `admin stores wired` lists which of the five stores were handed over
and whether an upload store was built.

Two knobs of the block are **reported rather than honoured**, by `unwiredKnobs`,
and only when they differ from the value the core applies. `admin.sessionTtl`:
the core signs the admin token with the reference's fixed `expiresIn: '24h'`
and the cookie with the matching `maxAge` (`admin.router.ts:585`, `:610`), and
exposes no option for either, so the deployed lifetime is 24h whatever the
document says. `admin.upload.maxFileSizeMb`: the upload routes bound a file at
`UploadMaxBytes`, a constant carrying the reference's multer limit of 5 MiB,
with no option beside it. Both knobs are `[new]` in the schema — inventions over
values the reference hard-codes — and their defaults are those values, so a
document that leaves them alone reports nothing. `ui.uploadDir` in its
filesystem spelling is the third report (§15.4).

### 16.9 Machine access: `admin.machineAccess.iam.principals`

| Path | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `admin.machineAccess.iam.principals` | IAM role or user ARNs | none | `AWESOME_AUTH_ADMIN_MACHINE_ACCESS_IAM_PRINCIPALS` (comma separated) | `AdminMachinePrincipalArns` |

A back-office service — an identity service that invites operators, deletes
users, revokes sessions — reaches the console's JSON API on an IAM-signed
request, instead of on a person's password and second factor kept in a vault.
The reference offers a service nothing better than the shared `adminSecret`;
the core's `AdminOptions.MachineAccess` (`admin-machine-access-is-a-host-seam`)
is the seam, and this block fills it with IAM.

**Who verifies the caller: API Gateway.** On a route with `AWS_IAM`
authorization it checks the SigV4 signature and the caller's
`execute-api:Invoke` permission before the function runs, and writes the
caller into `requestContext.authorizer.iam` of the payload 2.0 event — a place
no request header can reach. The function reads `userArn` from there and admits
the caller when its role or user is listed:

- `arn:<partition>:iam::<account>:role/[<path>/]<name>` admits **every session of
  that role**. API Gateway reports a role's caller as
  `arn:<partition>:sts::<account>:assumed-role/<name>/<session>` — the role's path
  dropped, and a session name chosen by whoever assumed the role — so the match is
  partition, account and role name, which name one role whatever its path.
- `arn:<partition>:iam::<account>:user/[<path>/]<name>` admits that user, path
  included.

Refused at start: a role-session ARN (its session name identifies nothing), the
root user, a wildcard, anything that is not a role or user ARN, a principal
named twice — a role with and without its path is one principal — and the whole
block while `admin.enabled` is off. The SAM parameter's `AllowedPattern` is the
same grammar, so all of these but the duplicate are refused at changeset time
rather than by a function that then serves no route at all. The variable and
the parameter are comma separated, so a role or user whose name or path holds a
comma — IAM allows one — can be listed only in the configuration document.

**The trust boundary is `lambda:InvokeFunction` on the auth function.** API
Gateway writes `requestContext.authorizer.iam` only on the internal API's
`AWS_IAM` route, but the function cannot tell an event API Gateway built from
one a principal built by hand: whoever may invoke the function directly can hand
it an event carrying a listed ARN and get everything a match gets — promote,
API keys (and with them the `apiKey` tools posture), webhooks, mail and UI
templates. Before this block a direct invocation gained nothing an HTTP request
could not. The template grants the permission to `apigateway.amazonaws.com`
alone, scoped by source ARN to the two APIs; keep it that way in the account —
an SCP or a permissions boundary denying `lambda:InvokeFunction` on the
function to every other principal — and treat any grant of it as a grant of the
console. And list only roles whose trust policy names the one calling service:
a role that a Cognito identity pool, a web identity or a broad trust policy can
assume admits every session of it.

**What a match gets.** Every route behind the guard — the users listing and
detail, `DELETE <admin>/api/users/{id}`, the session routes, promote — with no
token, cookie, CSRF pair, user-store read or policy evaluation; the core's
contract for the seam. Each grant raises `identity.admin.machine.access` with
the caller's own ARN (session name included), the method and the path: with
`tools.enabled` it is fanned out like any event (a telemetry row, a matching
webhook), and without an event bus it is a line of this log. A request a
browser originated — an `Origin` header, or `Sec-Fetch-Site` other than
`none` — is never offered to the match, and meets the session policy. An
unlisted caller, and every request with no IAM block — every request on the
public API — is left to the guard exactly as before.

**Where the route is.** The SAM template creates an internal API for it,
`AdminMachineApi` — a second HTTP API whose one route is
`ANY /admin/{proxy+}` with `AWS_IAM`, invoking the same function — whenever
`AdminMachinePrincipalArns` is set beside `EnableAdminConsole`. It is an origin
of nothing: the stack's distribution sends every path to the public API, which
carries no IAM route, so CloudFront never routes a request to the internal one.
The caller signs for service `execute-api` against the `AdminMachineApiEndpoint`
output, and its **own** IAM policy has to allow `execute-api:Invoke` on the
`AdminMachineApiInvokeArn` output — an HTTP API has no resource policy, so the
stack cannot grant it. The route is the template's mount, `/admin`; a
`ConfigFile` that moves `admin.basePath` leaves every machine call a `404`.

**The front door still applies — an open decision, with today's answer.**
Machine access does not lift `http.originVerify` (§19): with the check on, the
machine caller sends the front door's header too, read from the same secret, or
is refused with the bare `403` before the guard. That is the combination as
built and pinned (`TestAdminMachineAccessMeetsTheOriginCheck`), and it has a
cost the owner of the check has to weigh against the alternative:

- **As built:** the back-office service's role is granted
  `secretsmanager:GetSecretValue` on the front door's secret. Whoever holds that
  secret can call the public API's origin directly, past CloudFront and any WAF
  rule in front of it — which is what the check exists to prevent — so the
  secret now lives in two places and its blast radius is the service's.
- **The alternative, not implemented:** exempt from the check a request that
  arrived on the internal API — `requestContext.apiId` equal to
  `AdminMachineApi`'s id, passed to the function as a variable (the API resource
  does not depend on the function, so this makes no cycle) — and that carries an
  `authorizer.iam` block. The service then needs no secret, and the check
  changes contract: it stops being "only the front door may call the origin".

Until that is decided the first holds, and the cold start's `admin machine
access` line says whether the header is required.

**`twoFactor.required` leaves it alone.** A machine caller signs in nowhere: it
is admitted on a credential IAM verified, with no session, so the policy — which
is about the sessions people open — neither refuses it nor asks it for anything
(§7.1). That is what makes a console only machines call possible on a realm
whose people all sign in with two factors.

**A console for machines only.** `AdminMounted` still needs an access policy.
Under `is-admin-flag` with no root user and nobody flagged, no person can enter
the console and the machine principal is its only caller; it can flag a person
later through promote. The cold start names the principals, what they are
admitted to, and whether the front-door header is required (`admin machine
access`).

### 16.10 `admin.deleteUserRevokesProviderGrants` — erasure on the admin route

| Path | Type | Default | Env var |
|---|---|---|---|
| `admin.deleteUserRevokesProviderGrants` | boolean | `false` | `AWESOME_AUTH_ADMIN_DELETE_USER_REVOKES_PROVIDER_GRANTS` |

The core's `AdminOptions.DeleteUserRevokesProviderGrants` (core deviation
`sign-in-with-apple-and-revocation-on-deletion`). With it, `DELETE
<admin>/api/users/{id}` reads the user's provider links before the user is
deleted and then deals with them as `DELETE <apiPrefix>/account` does (§8.6):
each grant a link kept — Sign in with Apple's refresh token — is revoked at the
provider once, and every link is deleted. A failed revocation, an Apple link
that never kept a token, or a link that could not be deleted is logged at
warning level (`oauth grant not revoked on account deletion`, `oauth link not
deleted on account deletion`) and the deletion stands. Nothing else of the
account deletion comes with it.

It is for a realm whose erasure runs on the admin route — a back office on
`admin.machineAccess` (§16.9) deleting the auth user at the end of its own
erasure, with the users' own `DELETE <apiPrefix>/account` closed at the edge.
Apple requires the grant revoked when the account goes, whichever route deletes
it (App Store Review Guideline 5.1.1(v)).

Off, the route is the reference's. On DynamoDB the user's links are swept with
the user all the same (data model #6), so a link's refresh token is deleted
**unrevoked** and the grant stays alive at Apple until the person removes the
app in their Apple ID settings. The loader therefore warns when
`oauth.providers.apple` is configured beside `admin.enabled` with this off;
leave it off only if every deletion goes through `DELETE <apiPrefix>/account`.

A deletion that fails part-way is answered `500` and revokes nothing, since the
account may still be there. On DynamoDB the link sweep runs before the profile
is deleted, so a delete that failed after the sweep and is retried finds no
link left to revoke; that grant is not reported, and the person removes it in
their Apple ID settings.

### 16.11 `admin.deleteUserEmitsEvent` — the deletion event on the admin route

| Path | Type | Default | Env var |
|---|---|---|---|
| `admin.deleteUserEmitsEvent` | boolean | `false` | `AWESOME_AUTH_ADMIN_DELETE_USER_EMITS_EVENT` |

SAM parameter `AdminDeleteUserEmitsEvent` (`"true"` sets the variable; `"false"`,
the default, leaves the document's value).

The core's `AdminOptions.DeleteUserEmitsEvent` (core deviation
`admin-user-deletion-emits-user-deleted`). With it, a `DELETE
<admin>/api/users/{id}` that deleted the user publishes `identity.user.deleted`
exactly as `DELETE <apiPrefix>/account` does: the user id and nothing else, on
the same event bus, so an outgoing-webhook subscription to
`identity.user.deleted` receives the same envelope, in the same
`tools.outboundWebhooks.payloadVersion`, from either route — enqueued on
`tools.outboundWebhooks.queueUrl` when it is set (§17.4). It is published after
the provider grants when §16.10 is also on; a deletion that fails publishes
nothing. Nothing else of the account deletion comes with it.

It is for a realm whose erasure runs on the admin route (a back office on
`admin.machineAccess`, §16.9, with the users' own `DELETE
<apiPrefix>/account` closed at the edge) while services downstream keep a
projection of the user that the deletion has to reach.

Off, the route is the reference's and publishes nothing. The event has a bus
only with `tools.enabled` and a subscriber only with `stores.enable.webhooks`,
so the loader warns — it does not refuse, because a realm may set the option
ahead of the tools surface — when the option is on and `admin.enabled`,
`tools.enabled` or `stores.enable.webhooks` is off: until then a user deleted on
the admin route reaches no subscriber.

## 17. `tools.*`, knob by knob

The tools surface: `POST <tools>/track/{eventName}`, `POST <tools>/notify/{target}`,
`GET <tools>/telemetry`, and the router's own documentation pair — the
reference's `createToolsRouter` (`src/router/tools.router.ts`), which is a
**second router the host mounts beside the first** (`:114`), not a path under
the api prefix. This port mounts it where the reference's own
`swaggerBasePath` default says (`:127`): `tools.basePath`, `/tools`. Every
route comes from the imported adapter and nothing in this binary mounts one;
`cmd/auth/tools.go` builds `HTTPConfig.Tools` and the `AuthTools` facade behind
it, and — new with this block — the **event bus**, which is what makes the auth
core publish its `identity.*` events at all.

| Path | Type | Default | Env var |
|---|---|---|---|
| `tools.enabled` | boolean | `false` | `AWESOME_AUTH_TOOLS_ENABLED` |
| `tools.auth` | `none` / `session` / `apiKey` / `admin` | **none — an enabled block must name one (RS-16)**; `none` is the reference's open door by name and is warned at deploy time; the SAM template defaults to `apiKey`; see §17.6 | `AWESOME_AUTH_TOOLS_AUTH` |
| `tools.basePath` | absolute path | `/tools` | `AWESOME_AUTH_TOOLS_BASE_PATH` |
| `tools.telemetry.enabled` | boolean | `true` — mounts `track`, and the query when `stores.enable.telemetry` is on | `AWESOME_AUTH_TOOLS_TELEMETRY` |
| `tools.notify.enabled` | boolean | `true` | `AWESOME_AUTH_TOOLS_NOTIFY` |
| `tools.stream.enabled` | boolean | `true` — never mounted on the auth function; served by the SSE function when `tools.sse.distributor.type` is `dynamodb` (D9c), §17.3 | `AWESOME_AUTH_TOOLS_STREAM` |
| `tools.sse.enabled` | boolean | `false` — builds the manager; with the `dynamodb` distributor it publishes to the event log and the SSE function delivers, otherwise nothing listens, §17.3 | `AWESOME_AUTH_SSE_ENABLED` |
| `tools.sse.heartbeatIntervalMs` / `.deduplicate` | int / boolean | `30000` / `true` — passed to the manager; on the SSE function `deduplicate` decides, as in process, whether an event on several topics is framed once (under the first in broadcast order) or once per topic, §17.3.2 | `AWESOME_AUTH_TOOLS_SSE_HEARTBEAT_INTERVAL_MS`, `…_DEDUPLICATE` |
| `tools.sse.distributor.type: dynamodb` (D9c) | enum value | the one distributor this product implements — the event log in the table, which the SSE function polls; needs `stores.driver: dynamodb` (RS-14); `redis` and `sns` are refused in the `tools.sse.distributor.*` row, §17.3 | `AWESOME_AUTH_TOOLS_SSE_DISTRIBUTOR_TYPE` |
| `tools.sse.pollIntervalMs` (D9c) | int 100–5000 | `1000` — the SSE function's poll period while events arrive; backs off to 5 s after a minute of silence; below about 150 ms on two topics, 225 ms on three, the poll costs more than the connection's compute, §17.3.2 | `AWESOME_AUTH_TOOLS_SSE_POLL_INTERVAL_MS` |
| `tools.sse.eventLogRetentionSeconds` (D9c) | int 1800–604800 | `86400` — the event log's TTL and the replay horizon, §17.3 | `AWESOME_AUTH_TOOLS_SSE_EVENT_LOG_RETENTION_SECONDS` |
| `tools.sse.distributor.*` | block | `type: none`; `dynamodb` is the event log (the `distributor.type: dynamodb` row), whose connection is the store's own, so `endpoint`, `topicArn`, `username` and `password` are reported unwired beside it; **`redis` and `sns` are refused (RS-14)**, §17.3 | — (file-only; `type` has `AWESOME_AUTH_TOOLS_SSE_DISTRIBUTOR_TYPE`) |
| `tools.inboundWebhooks.enabled` | boolean | `true` — **refused (RS-15) unless `scriptRunnerFunction` is set; otherwise write `false`**, §17.5 | `AWESOME_AUTH_TOOLS_INBOUND_WEBHOOKS` |
| `tools.inboundWebhooks.scriptTimeoutMs` | int 100–30000 | `5000` — the core's `ScriptTimeout`: the deadline on one **whole** script run, cut to what the auth invocation has left; read only with the route mounted (reported as inert otherwise when changed), §17.5 | `AWESOME_AUTH_TOOLS_INBOUND_WEBHOOKS_SCRIPT_TIMEOUT_MS` |
| `tools.inboundWebhooks.scriptRunnerFunction` | Lambda name or ARN | empty — the script-runner function (D9d); the SAM template sets its own `ScriptRunnerFunction` under `EnableInboundWebhooks`, §17.5 | `AWESOME_AUTH_TOOLS_INBOUND_WEBHOOKS_SCRIPT_RUNNER_FUNCTION` |
| `tools.sse.replayLimit` (D9c) | int 1–10000 | `100` — the most events one resume replays; past it the stream writes a truncation comment, moves the client's cursor to now and continues live, §17.3.2 | `AWESOME_AUTH_TOOLS_SSE_REPLAY_LIMIT` |
| `tools.outboundWebhooks.payloadVersion` | string | `"1"` — the `version` member of every delivered envelope | `AWESOME_AUTH_TOOLS_OUTBOUND_WEBHOOKS_PAYLOAD_VERSION` |
| `tools.outboundWebhooks.defaults.maxRetries` / `.retryDelayMs` | int | `3` / `1000` — applied to every subscription row that carries no value of its own, §17.4 | `AWESOME_AUTH_TOOLS_OUTBOUND_WEBHOOKS_MAX_RETRIES`, `…_RETRY_DELAY_MS` |
| `tools.outboundWebhooks.queueUrl` (D9b) | string | empty — the in-process deliverer; an SQS queue URL enqueues every delivery for the webhook worker, §17.4 | `AWESOME_AUTH_TOOLS_OUTBOUND_WEBHOOKS_QUEUE_URL` |

Three stores are consumed, each behind its `stores.enable.*` flag and each now
listed by `driverStores` for both drivers (§4.1): `telemetry` (what track and
the bridge write, what the query reads; **required** by `tools.telemetry.enabled`),
`webhooks` (what every event is matched against for outgoing delivery), and
`apiKeys` (**required** by `tools.auth: apiKey`). Subscription rows and API
keys are *data* in those stores, written through the admin console's
`<admin>/api/webhooks` and `<admin>/api/api-keys` routes (§16), not
configuration. The console is therefore the second consumer of `webhooks` and
`apiKeys`, and a mounted console reads both whatever the tools block says;
`telemetry` reaches a route through the tools block alone. A flag switched on
while nothing consumes it — `telemetry` with `tools.enabled` off, or `webhooks`
and `apiKeys` with the block off and no console mounted, or `apiKeys` under a
posture other than `apiKey` with no console mounted — validates and is read by
nothing; the unwired-knob report names it at cold start (§17.1) rather than
refusing it, because that is how a document is staged one deploy ahead of the
block that reads it.

The smallest document that loads on this build, and why each line is there:

```json
{
  "tools": {
    "enabled": true,
    "auth": "session",
    "inboundWebhooks": {"enabled": false}
  },
  "stores": {"enable": {"telemetry": true, "webhooks": true}}
}
```

`auth` because an enabled block has to say who may reach it — there is no
default, and a block that names no posture is refused (RS-16) rather than
resolved to the reference's open door; it says `session` here because it is
the shortest document that loads, and §17.6 is why a deployed stack should say
`apiKey`, as the SAM template does. `inboundWebhooks.enabled: false` because
the default is `true` and RS-15
refuses it unless `scriptRunnerFunction` names a script runner (§17.5); `telemetry` because
`tools.telemetry.enabled` defaults to `true` and the query route has to have a
store; `webhooks` because a bridge with nowhere to look up subscriptions
delivers to nobody.

### 17.1 What the cold start tells you

`tools surface mounted` names the mount, the posture, which of the three stores
are behind it, which feature routes are on, and — in two lines that exist
precisely so nobody has to discover them from behaviour — that the stream is
**not mounted on this runtime** and that outgoing webhooks are **best-effort
until D9b**. `tools surface not mounted`, the default, says that no bus is
built either, so the core's `identity.*` events go nowhere.

`the tools routes are unguarded` is the warning for `tools.auth: none` — and
for `tools.auth: admin` behind `admin.accessPolicy: open`, the same door — and
repeats the price §17.6 puts on it. `the tools routes answer whoever the admin
console admits` is the `admin` line — not a warning — naming the policy and the
console's refusals, the redirect included. `the tools routes answer any signed-in
user, and anyone can sign up` is the warning for `tools.auth: session`, for the
same reason in a different key: it names the store-wide telemetry read, the
body-supplied `userId` and the remedy (`apiKey`), and says whether a cookie
caller is held to the CSRF double-submit. `the tools routes answer any active
API key` is the `apiKey` line — not a warning — and states the two things the
core decides: no scope is required, and a refusal is a bare `401`. `the SSE
manager reaches no connection on this runtime` is what `tools.sse.enabled:
true` gets. And the unwired-knob report names `tools.stream.enabled` on every
tools deployment without the `dynamodb` distributor (and `tools.sse.enabled`
when set), with the remedy that makes them live — the event log and the SSE
function (§17.3) — and so are the event log's three knobs set away from their
defaults without it, and a distributor connection field beside it — and any of `stores.enable.telemetry`,
`.webhooks` or `.apiKeys` that is on while nothing consumes it (`telemetry` with
the block off; `webhooks` and `apiKeys` with the block off and no admin console
mounted; `apiKeys` under a posture other than `apiKey` with no console mounted,
since the console's routes are the other reader of those two stores).

`inbound webhooks mounted` (D9d) names the route, the script runner it invokes,
the deadline, and the two facts an operator must not have to infer: the
sandbox is the runner's IAM role, and the route is unguarded, as the
reference's is. `inbound webhooks not mounted` says the route answers `404`.
`tools.inboundWebhooks.scriptRunnerFunction` named with the route off is
reported as an inert knob.

### 17.2 The bridge: the core's own events reach the sinks

This is the block's substantive decision, and it is registered
(`library-events-are-bridged-into-the-tools-fan-out`).

The imported core publishes twenty-three `identity.*` events — a login, a
failed login, a logout, a rotation, an account created, deleted, linked, and so
on — onto the bus this block now hands it. By the core's default those events
reach the bus and **stop**: the `AuthTools` facade's four sinks (the telemetry
store, the bus, the SSE manager, the outgoing webhooks) are fed by `Track` and
by nothing else, exactly as in the reference, and the core names the
consequence *the monitoring gap* — "a deployment can believe it is receiving
login failures and not be".

This product closes it. With `tools.enabled`, **every event the core raises is
fanned out exactly as a tracked event is**: persisted to the telemetry store
when one is enabled, and delivered to every outgoing webhook whose `events`
list names it, with the same envelope, headers and signature a tracked event
gets. One login is one telemetry row and one delivery per matching
subscription. A subscription on `identity.auth.login.failed` receives failed
logins; `GET <tools>/telemetry?event=identity.auth.login.success` lists logins.

How it is done matters, because the obvious way is wrong. The core exposes
`AuthTools.Bridge` for this, and it is deliberately **not** used: `Bridge` is a
wildcard subscription on the facade's own bus, the one `Track` publishes on at
its second step, so it hears `Track`'s own publication and records **every**
tracked event twice under two ids — not only events tracked under an
`identity.*` name, every event `POST <tools>/track` ever tracks. The first
version of this block did that and its own tests found it. Instead the product
keeps **two buses**: the core is handed one, the facade is built on a private
one nothing subscribes to, and a single wildcard subscription on the core's bus
calls `Track` with the event's own name, payload and identifiers. No loop is
possible and nothing is doubled. The two buses are both exported for a host
embedding the package — `App.Events` carries what the library raised,
`App.Tools.Events` carries everything that was fanned out.

What it costs: one telemetry `PutItem` per `identity.*` event, awaited on the
request goroutine (about a millisecond against DynamoDB Local, single-digit
milliseconds in a region), and one outgoing delivery per matching subscription.
`docs/cost-model.md` §2.8 has the arithmetic.

### 17.3 The stream is not mounted on this runtime

`GET <tools>/stream` answers **404 in every configuration**, whatever
`tools.stream.enabled` says. This is the registered deviation
`tools-stream-is-not-mounted-on-api-gateway`, and the reason is the transport,
not the route.

Server-Sent Events is a response that stays open. API Gateway — the REST API
and the HTTP API alike — buffers the integration response and enforces a
29-second integration timeout, so behind it the route would be a response that
ends every 29 seconds carrying whatever had been buffered. `EventSource`, the
browser client the reference wrote the route for, reconnects on a dropped
connection automatically and forever. The steady state would be a reconnect
loop delivering frames late and in batches while billing a held-open invocation
per client per 29 seconds — `docs/cost-model.md` §3.1 prices a connection-hour
at USD 0.024 at 512 MB. That is not SSE, and it is not a degraded SSE either; it
is a spinner that bills.

So the route is off, and 404 is chosen over any other answer because it is the
reference's own answer for a route the host did not mount, and because it is
the one status `EventSource` treats as terminal: the specification fails the
connection on any status but 200 and does not reconnect. A client learns the
absence at once.

**`tools.sse.distributor` must be `dynamodb` for anything to listen, and
`redis` and `sns` are refused as not implemented in this product (RS-14).** On
Lambda a distributor is not an optimisation but the whole feature: every
concurrent invocation is its own process, so a manager without one reaches
only the connections of the environment that happened to serve the tracking
request — which is almost never the environment serving a stream — and nothing
says so. A document that names `redis` or `sns` has asked for cross-instance
delivery this build does not provide, and refusing it is what keeps that from
being discovered by watching one stream miss events. `dynamodb` on a driver
that is not DynamoDB is refused by the same rule: the log is a partition of
the table. The rule fires under `tools.enabled` whether or not
`tools.sse.enabled` is set, because the type is the statement of intent.

`tools.sse.enabled: true` with no distributor is honoured as far as it goes:
the in-process manager is built, `Track` and `Notify` broadcast into it, and
the cold start says that nothing is listening.

**What D9c brought** is the rest of this section: the stream on a Lambda
Function URL with response streaming, in a function of its own at its own
memory size, joined to the auth function by the event log. The auth function
is unchanged in what it serves — `DisableStream` stays set there, and the
deviation stays, because a client of the API Gateway URL still gets `404` —
and RS-14 is narrowed rather than retired.

#### 17.3.1 The SSE function (D9c)

The SSE function is the auth function's own artifact started with a second
entry point, `AWESOME_AUTH_ENTRYPOINT=stream` (`cmd/auth/stream.go`). It is the
same composition — the same configuration document, the same two signing
secrets, the same stores, the same core, the same `tools.auth` guard — with a
different Lambda runtime contract: a Function URL in `RESPONSE_STREAM` mode
hands it an event and takes back a reader, where the auth function takes JSON
and returns JSON. A separate binary with its own composition was considered
and rejected: Go cannot import a main package, so it would have been a second
copy of the token verification, the session check and the four postures that
no test could hold to the first. The template gives the SSE function a subset
of the auth function's environment, value for value
(`template_test.go` `TestTheSseFunctionIsASubsetOfTheAuthFunction`).

What it serves is `GET` on `<tools>/stream`, and `404` for every other request —
`HEAD` and `OPTIONS` on that path included — from its outermost handler, so a
refused request meets neither the CORS layer (which would answer a preflight
`204` for any path of the composition), nor the access log, nor the console's
login limiter. `HEAD` is refused because the core serves it as a full stream,
billed for a segment; `OPTIONS` because `EventSource` never sends one. Its
tools router has every feature but the stream switched off. The route is the core's own chain —
`?token=` copied into `Authorization: Bearer`, then the guard, then
`StreamTopics` and `SseManager.Serve` — with one hook between the guard and
the handler that resolves the client's `Last-Event-ID`, follows the event log
for the connection's topics, and writes the resume prelude after the
`connected` frame. [docs/sse.md](sse.md) states what a client receives and is
promised.

It refuses to start without `tools.enabled`, `tools.stream.enabled`,
`tools.sse.enabled` and the `dynamodb` distributor, because a Function URL
that answered `404` or `503` to every connection would look deployed while
serving nothing. A native `EventSource` gives up on the first such answer —
it does not reconnect after any status but `200` — so the cost is a feature
that silently does not work; a polyfill that retries would add an invocation
per retry.

#### 17.3.2 The event log and its three knobs

`tools.sse.distributor.type: dynamodb` makes every broadcast in the auth
function one `PutItem` per topic a stream can hold (`global`, `tenant:<t>`,
`user:<u>`; a `session:` or `custom:` copy is not written, since no stream can
hold it), and the SSE function polls the log for its one connection
([spec/data-model.md](spec/data-model.md) §1.5, "The SSE event log"). The
SAM template sets it, with `tools.sse.enabled`, on both functions whenever
`EnableSse` is on — and that is the only way it should be set. The auth
function cannot see whether an SSE function exists: a `ConfigFile` that names
the distributor on a stack deployed without `EnableSse` makes every event a
write per topic that nothing reads (cost model §3.1, about USD 5 more per
million logins), and the cold start cannot say so; it says only that the log is
written. The distributor's connection fields (`endpoint`, `topicArn`,
`username`, `password`) are for `redis` and `sns`; the log uses the store's own
connection, and the fields are reported unwired beside it.

The SSE function hands every topic's copy of one event to the core's manager
back to back, in the order `Track` broadcasts them (`global`, `tenant:`,
`user:`), so `tools.sse.deduplicate` does exactly what it does in process:
framed once under the first of them, or once per topic with it off. When the
copies become visible in two different polls they are no longer adjacent;
the copy read first is the one framed, and with deduplication off the late
copy follows.

- `tools.sse.pollIntervalMs` (default `1000`, 100–5000) is the poll period
  while events arrive. After a minute with nothing new the loop polls every
  five seconds, and the next event snaps it back. The numbers are argued
  against the poll's read bill in `docs/cost-model.md` §3.1: a poll is one
  eventually-consistent Query per topic, and at one second on three topics it
  is about a fifth of a 128 MB connection's compute; the back-off takes an
  idle connection's reads down five-fold for at most four seconds of added
  latency on the first event after a quiet minute. The floor of 100 ms is a
  floor on latency, not a point of balance: by the same prices the poll costs
  more than the compute below about 150 ms on two topics and 225 ms on three.
- `tools.sse.eventLogRetentionSeconds` (default `86400`, 1800–604800) is the
  log's TTL and the replay horizon. The floor is two fifteen-minute segments,
  because a quiet segment leaves a client with a cursor a segment old, and a
  retention shorter than that would answer an ordinary reconnect with "replay
  truncated". Storage is the cost of a longer one (§3.1 of the cost model), and
  so is exposure: the log holds every identity event's record — email, IP,
  user agent, session id — for as long as this says (§17.6).
- `tools.sse.replayLimit` (default `100`, 1–10000) is the most events one
  resume replays. Past it the stream writes `: replay truncated: the replay
  reached <n> events and the rest was skipped; resuming from now` and an
  id-only frame naming the jump, after the last replayed event, and continues
  live. It exists because a cursor is the client's to write: any caller the
  guard admits can send one dated to the horizon — the all-zero ULID is one —
  and without the limit each connection would page through the whole retention
  of `global`. With it a resume costs a few pages of reads (cost model §3.1). A
  hundred is the few seconds a segment-end reconnect misses on a topic carrying
  thirty events a second.

#### 17.3.3 `AuthType: NONE`, and what each choice costs

A Function URL is either `AWS_IAM` — reachable only with a SigV4 signature,
which a browser does not have, so in practice only through CloudFront's origin
access control — or `NONE`, public, with the function's own code as the gate.
The two shapes on the table were:

1. **`AWS_IAM` behind OAC, with the stack refusing `EnableSse` without
   `EnableCloudFront`.** The URL stays private. The costs: SSE would require
   the distribution, which is off by default, and OAC signs the origin request
   in the `Authorization` header — so a bearer client's own `Authorization`
   could not reach the guard, and only `?token=` and the cookie would work.
   An anonymous caller costs CloudFront a request (inside the free tier) and
   the function nothing.
2. **`NONE`, the handler's own guard as the only gate.** Reachable with or
   without CloudFront, with every credential form the posture's guard reads
   (which forms reach it from which client is [sse.md](sse.md) §2's table), and
   a refused request is **an invocation that cannot be avoided** — with
   `AuthType: NONE` Lambda runs the function for every request that reaches the
   URL. What it costs, per million, at 128 MB and a few milliseconds:

   | refused request | Lambda requests | duration | log ingestion (USD 0.50/GB) | total |
   |---|---|---|---|---|
   | any path or method but `GET <tools>/stream` — the path gate's `404`, the outermost handler, no access-log line | 0.20 | ~0.01 | ~0.18 (Lambda's own `START`/`END`/`REPORT`, ~350 bytes) | **~USD 0.38** |
   | `GET <tools>/stream` with no or a wrong credential — the guard's `401`/`403`, one access-log line | 0.20 | ~0.01 | ~0.30 | **~USD 0.51** |
   | the same under `apiKey` with a real key's prefix and a wrong secret — the core runs bcrypt at the key's cost, about a second at 128 MB (estimated from ~300 ms at 512 MB) | 0.20 | ~1.70 | ~0.30 | **~USD 2.20**, and each holds a slot for that second |

   The rate is bounded by concurrency, not by anything else: twenty slots at
   ~5 ms a refusal is **about 4 000 refusals a second**, 14 million an hour,
   **USD 5.50–7.30 an hour** — several thousand dollars a month if sustained,
   none of it behind API Gateway throttling or any WAF when the caller goes to
   the URL directly. And **refusals and listeners share the reserved slots**: a
   flood of anonymous requests that keeps all twenty busy locks every listener
   out with `429`, which a native `EventSource` does not retry. A key prefix is
   not secret (the console lists it), so about seventeen wrong-secret requests a
   second against one real prefix hold every slot on their own. The product
   keeps a refusal as cheap as it can: the path gate is the outermost handler,
   so a `404` writes no line of the product's own, and a refused stream writes
   one. No alarm is added for it — the free ten alarm metrics are spent — but a
   sustained flood holds the reservation full, which is what
   `SseConcurrencyAlarm` (§17.3.4) sees after fifteen minutes.

   The mitigations are deployment choices. **CloudFront in front**
   (`EnableCloudFront`): clients then open the stream on the distribution and
   never learn the Function URL's host — a random name AWS assigns, not derived
   from the stack — and the distribution can carry a WAF rate rule; the URL
   itself stays public, so that is a bound on the path clients use plus
   obscurity, not a gate. **Or keep `EnableSse` off**, which is the default and
   deploys nothing. The shape that is a gate, `AWS_IAM` behind origin access
   control (option 1), is not offered by this template.

**This product takes (2).** A stream that only works with CloudFront on would
make the feature depend on a switch that is off by default, and would break
the one credential form service clients use; the exposure it takes instead is
the table above, bounded by the reservation in rate and by its slots in
availability. What (2) does not bound either is an *authenticated* caller
holding streams open — every held stream is billed whoever holds it, and under
`tools.auth: session` anyone can register — which is what
`SseReservedConcurrency` is for, and an `apiKey` connect costs its bcrypt once
per segment, about a second of 128 MB compute (USD 0.000002).

#### 17.3.4 The concurrency ceiling

`SseReservedConcurrency`, default **20**: the number of simultaneous
listeners, since one stream holds one execution environment. At 128 MB that
bounds the stream's **compute** at USD 0.12 an hour — about USD 88 a month if
every slot were held around the clock — and keeps listeners out of the pool
the auth function's logins draw from. It is not a cap on the stream's bill:
the poll's reads grow with the events a listener is sent, and refused requests
(§17.3.3) are bounded in rate by it, not in total; cost model §3.1 has both.
Past it a new connection is refused with `429`, which a native `EventSource`
treats as terminal — it does not reconnect after any status but `200` — so a
refused listener stays disconnected until the application recreates the
source (polyfills may retry). `SseConcurrencyAlarm` fires at 15
(`SseConcurrencyAlarmThreshold`) held for fifteen minutes, before the
reservation starts refusing. Empty means no reservation; an account whose
concurrency limit is low — new accounts can start at 10 — cannot reserve 20
and should set a smaller number or none.

#### 17.3.5 Which URL a client opens, and the CloudFront behaviour

With `EnableCloudFront` on, the distribution gains one behaviour: the path
`<ToolsBasePath>/stream` goes to the Function URL, uncached (the stack's
no-store policy), every viewer header, cookie and query string forwarded
(`Last-Event-ID`, the access-token cookie, `?token=`), not compressed — an edge
that compresses a streamed response holds bytes back — with an origin read
timeout of 60 seconds that the 30-second heartbeat keeps a quiet stream
inside. Clients then open the stream on the same origin as everything else.
With CloudFront off they open it on the Function URL itself. The `SseStreamUrl`
output is whichever applies; `SseFunctionUrl` is always the URL itself.

**Which clients that serves depends on the posture and on this switch**, and
[sse.md](sse.md) §2 has the whole table. In short: a browser `EventSource`
needs `tools.auth: session` (or `none`), because under `apiKey` neither of its
credentials is an API key; the access-token cookie reaches the stream only on
the distribution, because it is host-only and set by the host that served the
login; and with CloudFront off a browser page, which is never on the Function
URL's origin, needs the tools mount under the api prefix with its origin in
`AllowedOrigins` (§17.3.6) and `?token=`. `apiKey` is for service clients
sending `X-Api-Key` — without `?token=`, which the core copies over any
`Authorization` header.

The family's clients hard-code `<apiPrefix>/tools/stream`. That is served when
`ToolsBasePath` is `<apiPrefix>/tools` — the mount their `track` and `notify`
calls need anyway — which is why the behaviour follows `ToolsBasePath` rather
than hard-coding a prefix.

#### 17.3.6 CORS, decided by the same rule

The Function URL carries no CORS configuration of its own. The product's CORS
layer runs in the SSE function exactly as in the auth function, so the stream
path is answered as the tools mount is: outside the layer when the mount is
beside `http.apiPrefix` (the reference's tools router has none), inside it
when the mount is under the prefix (§17 above, `corsExemptMounts`).
Configuring the URL's CORS as well is how a response ends up with two
`Access-Control-Allow-Origin` headers, which a browser rejects. Behind
CloudFront, for a page served from the distribution, the stream is same-origin
and CORS does not arise.

The reference's geometry rule assumes a page on the tools router's own origin,
and **with CloudFront off that is never true**: the Function URL host is no
page's origin. So in the default geometry — CloudFront off, `ToolsBasePath` at
`/tools`, beside the prefix — the stream answers no `Access-Control-Allow-Origin`
and **no browser page on any origin can use it**; only non-browser clients can.
A browser client there needs either CloudFront, or the mount under the prefix
(`ToolsBasePath=<ApiPrefix>/tools`) with its page's origin in `AllowedOrigins`.
The failure is not free: the specification treats a CORS failure as a network
error, which `EventSource` re-establishes, and every attempt is a `200` stream
the function cannot tell was discarded — a reconnect loop billed per
connection. The template does not refuse the combination, because non-browser
clients are a legitimate use of it.

#### 17.3.7 What the cold start says

The auth function logs `the SSE manager publishes to the event log`, and says
it cannot tell whether an SSE function is deployed. The SSE function logs
`SSE function: serving GET <tools>/stream and nothing else` with the three
knobs; warns when the heartbeat is off or 60 seconds or more, because
CloudFront would cut a quiet stream; says under `apiKey` that `the stream is
for API-key clients: no browser EventSource can open it`; and warns under
`session` that `the stream answers any signed-in user, and anyone can sign up`
— every connection holds `global`, which carries every identity record
(§17.6). Without the `dynamodb` distributor both stream knobs are reported as
unwired (§17.1), as before.

### 17.4 Outgoing webhooks: in process by default, queued with `tools.outboundWebhooks.queueUrl`

Subscriptions live in the webhook store — rows with a `url`, an `events` list,
a `secret`, and optional `maxRetries` and `retryDelayMs` — written by the admin
API and matched on every event, tracked or bridged. A delivery is the reference's
wire exactly: one POST with the envelope
`{event, timestamp, data, metadata, version}`, headers `X-Webhook-Event`,
`X-Webhook-Delivery`, `X-Webhook-Timestamp` and, with a secret,
`X-Webhook-Signature: sha256=<hex HMAC-SHA256 of the body>`. `version` is
`tools.outboundWebhooks.payloadVersion`. The client is the same correlating
client every outbound call of this binary goes through, so a delivery carries
the caller's `X-Correlation-Id`.

`tools.outboundWebhooks.defaults.maxRetries` and `.retryDelayMs` are applied
to every row that carries **no value of its own** — the row's own value wins,
which is what §1.15 of the schema means by "per-webhook rows may override
them". With the schema defaults, which equal the core's built-in `3` and
`1000`, the knobs change nothing.

**Which deliverer is in force** is one knob, and the cold-start line
`tools surface mounted` says which in its `outgoingWebhooks` attribute:

| `tools.outboundWebhooks.queueUrl` | Deliverer | Guarantee | Registered as |
|---|---|---|---|
| empty — the default, and the template's with `EnableWebhookQueue` off | the core's in-process HTTP deliverer | best-effort: races the response | `outgoing-webhook-delivery-races-the-response` |
| an SQS queue URL — the template sets it with `EnableWebhookQueue: "true"` | enqueue on SQS; `cmd/webhook-worker` POSTs | at-least-once, retried on the reference's schedule, dead-lettered after the last attempt | `queued-webhooks-are-delivered-at-least-once`, `queued-webhook-retries-reuse-the-delivery-id` |

The knob is `[new]` (`AWESOME_AUTH_TOOLS_OUTBOUND_WEBHOOKS_QUEUE_URL`); the
loader refuses a value that is not an `https` URL with a queue path. Set with
`tools.enabled` off or `stores.enable.webhooks` off it is inert, and the cold
start reports it as an unwired knob rather than refusing it.

#### Without the queue

**Delivery is best-effort on this runtime**, and that is the registered
deviation `outgoing-webhook-delivery-races-the-response`. The core delivers on
a goroutine detached from the request and writes the response without waiting
— the reference's fire-and-forget, reproduced — and a Lambda freezes the
execution environment the moment the response is written. A delivery that has
not completed by then completes, if that environment is ever thawed, during
some later invocation; the retry schedule of 1 s, 2 s and 4 s between attempts
is almost never honoured; and no record of the outcome exists anywhere. A
receiver that answers within the request's own lifetime gets every delivery;
one that does not may get it late, once, or not at all. Synchronous delivery on
the request goroutine was rejected — a slow receiver would be a slow login,
times the schedule, and the function timeout would still lose the tail.

#### With the queue (D9b)

The core's `WebhookDeliverer` seam receives an attempt that is already built,
signed and numbered, with no secret in it. The queued deliverer puts it on SQS
whole — URL, the complete header set with the signature, and the body bytes
base64-encoded so they arrive as the bytes that were signed — and the webhook
worker POSTs it with the core's own HTTP deliverer. The envelope, the headers,
the signature and the numbering are unchanged; only the transport is.

- **The response waits for the enqueue.** A Lambda freezes when it answers, so
  the auth function waits — at most two seconds — until every delivery the
  request started is stored on SQS before handing the response to the runtime.
  That is one `SendMessage` (tens of milliseconds) on the requests that match a
  subscription, and nothing on the rest. If the bound expires (SQS unreachable,
  or an enqueue being retried), the response is released and that request's
  log line says `outgoing webhook enqueue still in flight`. An envelope too
  large to queue does not wait at all: the refusal is permanent, so the
  response is released at the first one (see **Size**).
- **The retry schedule is the reference's, per subscription.** At most the
  row's `maxRetries` further attempts, the first after its `retryDelayMs`, each
  wait twice the last — with the defaults, four requests with waits of 1 s, 2 s
  and 4 s. The count and the delay are the ones the core resolved for the event
  (the row's own values, or `tools.outboundWebhooks.defaults` for a row with
  none) and travel with the message, so editing a subscription changes the
  next event's schedule and never an event already queued. The worker waits by
  setting the message's visibility: whole seconds, rounded **up**, and capped
  just under SQS's twelve hours, so a schedule that reaches half a day waits
  half a day and no longer. The wait is set on one copy of the message: an SQS
  duplicate copy that happens to be visible when an attempt fails can make the
  next attempt at once, ahead of the schedule — rare, and it spends a slot of
  the budget as numbered. An enqueue that fails is retried by the core on the
  same back-off and **spends one attempt** of the row's budget.
- **Retries carry the same `X-Webhook-Delivery`.** The reference mints a fresh
  id per attempt; here every attempt at one queued message carries the id the
  core minted for the attempt it enqueued, so a receiver sees one id per queued
  message and can deduplicate the worker's retries and duplicates on it
  (`queued-webhook-retries-reuse-the-delivery-id`). That is one id per event
  and subscription in the normal case, not always: an enqueue the core retried
  after an ambiguous failure is a second message with a second id (next
  bullet). `X-Correlation-Id` is
  carried across the queue and set on the POST, as the in-process client does.
- **At-least-once, with a 24-hour idempotency window.** The worker claims each
  delivery in a ledger item in the table (`docs/spec/data-model.md` §1.9) before
  it POSTs, so two copies of one SQS message make one request, and a delivery
  already acknowledged is never re-sent within 24 hours of its last attempt.
  The receiver can still see one event twice, which the reference's
  at-most-once delivery never produces (`queued-webhooks-are-delivered-at-least-once`),
  in two ways. A worker that stops after the receiver answered and before the
  ledger recorded it is retried: the same request, same `X-Webhook-Delivery`,
  twice. And an enqueue that fails ambiguously — the two-second deadline
  expires after SQS has already stored the message — is enqueued again by the
  core under a fresh id: two deliveries with two ids, which no header joins; a
  receiver that must be exactly-once needs a key of its own in the payload.
  The ledger's window is refreshed at every attempt, so it outlives any wait
  the schedule sets; a message left waiting more than a day behind a backlog
  can outlive it, and then gets its attempts again and may be delivered twice.
- **The dead-letter queue.** When a subscription's attempts are spent, the
  message goes to the dead-letter queue (the stack output
  `WebhookDeadLetterQueueUrl`), kept fourteen days from the hand-off, with a
  `DeadLetterReason` attribute:

  | reason | what happened |
  |---|---|
  | `exhausted` | every attempt refused; `LastStatus` is the receiver's last answer, absent after a timeout or a connection failure |
  | `receive-ceiling` | a refused attempt, with attempts left, on the queue's last receive: the queue's `maxReceiveCount` (template parameter `WebhookQueueMaxReceiveCount`, default 12) ran out first. Every receive counts, including the two below, so a row can meet it with fewer attempts than it asked for |
  | `busy-at-ceiling` | a duplicate copy, bounced off another invocation's live claim, on its last receive; the other copy carries on, and the ledger says whether it delivered |
  | `ledger-unavailable` | the ledger could not be reached on the last receive, so no request was made |
  | `expiring` | a failing message whose next attempt would come within twelve hours of `WebhookQueue`'s fourteen-day retention, after which SQS deletes it without a redrive |
  | `abandoned-earlier` | a copy received after the delivery was already given up; the first copy carries the real reason, if its hand-off succeeded |
  | `malformed` | a message the worker could not schedule |

  A message with **no** reason was redriven by SQS itself: the worker did not
  finish its last receive (it crashed or timed out, or its own hand-off to the
  DLQ failed). Such a message keeps its original enqueue time, so the DLQ keeps
  it fourteen days *less* its time on the webhook queue. **A message that is
  never received within the webhook queue's fourteen days is lost without a
  trace** — a backlog deeper than the worker drains in that time, or a worker
  that cannot start: SQS deletes it and redrives nothing, and no alarm watches
  the queue's age (it would be one more alarm metric, USD 0.10 a month past the free ten;
  `docs/cost-model.md` §3.3). One alarm watches the DLQ's depth; nothing
  redelivers from it automatically — replaying a message is sending its body
  and attributes back to the webhook queue, and it will then carry the same
  delivery id, which the ledger has already recorded as abandoned, so a replay
  within 24 hours of the last attempt goes straight back to the dead-letter
  queue without a request; delete its `IDEM#webhook#<deliveryId>` item first to
  replay sooner.
- **Size.** An SQS message is at most 256 KiB, body and attributes together,
  and base64 makes the envelope budget about 190 KiB. An event whose envelope
  is larger cannot be queued; the refusal reaches the log as a `tools fan-out`
  warning, and the response is released at once rather than after the flush
  bound. What a caller can still cost: nothing caps a `POST <tools>/track`
  body before it reaches the fan-out, so under `tools.auth: none` anyone, and
  under `session` any self-registered user (§17.6), can send an event of up to
  ~190 KiB that a subscription matches and have it queued — three billed SQS
  requests per `SendMessage`, receive and dead-letter hand-off (SQS bills per
  64 KB), and the full retry schedule if the receiver refuses it
  (`docs/cost-model.md` §3.3). Over the budget, the request costs one
  serialisation and no enqueue.
- **What a queued message holds, and for how long.** The whole signed
  request: the receiver URL — where a Slack- or Zapier-style endpoint keeps its
  capability token — the headers, and the body, which is every `identity.*`
  payload with its email addresses (including what was typed into a failed
  login), IP, user agent and session id. Never the subscription's secret. It
  lives on the webhook queue until it is delivered or dead-lettered (at most
  fourteen days) and on the DLQ fourteen days more, encrypted at rest (SSE-SQS)
  and readable by any principal in the account with `sqs:ReceiveMessage` on
  the queue. A retention policy for personal data has to count both queues.

The stack side is `EnableWebhookQueue` in the SAM template, with
`EnableTools`; off, none of it exists and nothing of it is billed
(`docs/cost-model.md` §3.3).

### 17.5 Inbound webhooks run in the script runner (D9d)

`tools.inboundWebhooks.enabled` defaults to `true`, because the reference
mounts `POST <tools>/webhook/{provider}` by default, and **a tools document
that leaves it there without naming a script runner is refused at cold start
(RS-15)**. It has to set `tools.inboundWebhooks.scriptRunnerFunction`, or say
`tools.inboundWebhooks.enabled: false`. That is the registered deviation
`inbound-webhooks-are-refused-without-a-runner`, narrowed by D9d in place: the
id and the rule number are D9a's, because the failure they prevent is the same
one.

The reason is what the route does with a subscription row's `jsScript`. The
reference runs it in an in-process `vm`; the imported core will not
(`inbound-webhook-script-runs-out-of-process`) and hands script, body and
action allowlist across an `InboundScriptRunner` seam it fails **closed**
without: `400`, nothing tracked. Every webhook provider treats a non-2xx as
undelivered and redelivers — for hours, some for days — so a deployment that
came up with the route mounted and no runner would answer a retry storm from
the first event.

The runner is `cmd/script-runner`, a Lambda of its own that the auth function
invokes synchronously (`internal/integration/aws`, `LambdaScriptRunner`), and
**its IAM role is the sandbox**: it writes its own log group and nothing else.
The auth function links no JavaScript engine at all
(`TestTheAuthBinaryLinksNoJavaScriptEngine`); the runner embeds goja. The SAM
template creates the function, its role, its log group, its one alarm and the
`lambda:InvokeFunction` grant under `EnableInboundWebhooks`, and sets this knob
to it; a deployment that runs the function elsewhere names that one here.

| Knob | Effect |
|---|---|
| `scriptRunnerFunction` | the function invoked; empty with the route on is RS-15. Named with the route off, it is reported as an inert knob |
| `scriptTimeoutMs` | the core's `ScriptTimeout`: the deadline on the **whole** run, not the reference's synchronous part. A run that reaches it is refused `400` and redelivered. The auth function waits on the run, so the invoker cuts it to the auth invocation's remaining time less a second (the core drops that deadline; `App.Handle` records it); keep the function's `Timeout` above it, and the SAM template's `ScriptRunnerTimeout` at this in seconds plus one — the template caps it at 28 000. Read only with the route mounted; changed with the route off, it is reported as an inert knob |
| `runtimeSettings.enabledWebhookActions` (§11) | the global half of the action allowlist, intersected with each row's `allowedActions`; read only with the route mounted |

What a script sees and what each outcome does — a result is tracked, a script
that decided nothing **or threw** is acknowledged, a run that could not be
completed is refused and redelivered — is the operator runbook,
[inbound-webhooks.md](inbound-webhooks.md), with the engine decision, what an
action is, and the two edits (manifest and IAM) that add one. The runner's
manifest ships **empty**, so no action is callable on this build, and
`GET <admin>/api/actions` answers `[]` whatever the manifest holds
(`admin-actions-list-omits-the-runner-manifest`). A row with no script is
acknowledged and tracks nothing — the reference with no `onWebhook`, which is a
host callback this product has no configuration path into. The engine's
differences from V8 are the registered deviation
`inbound-webhook-scripts-run-on-goja`, and the one behaviour that differs from what the
reference's code *means* rather than what it does — this runner awaits the
script, the reference's cross-realm `instanceof` skips the await — is
`inbound-webhook-scripts-are-awaited`. Costs are
[cost-model.md](cost-model.md) §3.3.

**Who can make it run.** The route has no guard and checks no signature, as
the reference's does not, so a caller that names a provider with a stored
script runs it, at the caller's rate. The SAM template caps the runs in flight
with `ScriptRunnerReservedConcurrency` (5 by default, free), and with
`rateLimit.enabled` the route shares the `rateLimit` budget (§14) per client
address and provider, answering the registered `429` before the runner is
invoked (`rate-limited-routes-answer-429`) — it has no name in
`rateLimit.scope`, like the console's two limited routes, and follows
`rateLimit.enabled` alone. A provider that sends more than `rateLimit.max` per
window from one address is refused and redelivers.

### 17.6 The four postures, priced

The core mounts nothing until the host has said who may reach the guarded
routes (`tools-router-requires-an-explicit-guard-decision`), and this product
says it from `tools.auth`. The guard covers track, notify and the telemetry
query — the routes the reference spreads its `...protect` onto
(`tools.router.ts:141, :166, :227`) — and **not** the documentation pair, which
the reference registers with no guard (`:333, :348`) and which therefore
answers anyone who can reach the mount whenever `docs.swagger` resolves on
(§12.1 — the same knob, the same `auto`, and the same
`Content-Security-Policy`: `docs-page-carries-a-content-security-policy` covers
the tools pair as it covers the auth router's, because a mitigation that
covered one Swagger page on this origin and not the other would be bypassable
one path over).

**Unset** — refused. An enabled block that names no posture does not start
(RS-16, [decisions.md](spec/decisions.md) D-21): there is no default, because
the only one the reference would supply is its open door, and silence must not
resolve to that.

**`apiKey`** — for a caller that is a service rather than a person, and **the
SAM template's default**. The guard is the core's `APIKeyMiddleware`:
`X-Api-Key: ak_…` or `Authorization: ApiKey ak_…`, looked up by prefix and
verified by bcrypt against the API-key store, with the key's own IP allowlist
and expiry honoured. It requires `stores.enable.apiKeys` (`STORE`), and keys
are minted through the admin console's `<admin>/api/api-keys` routes (§16) —
on a deployment with the posture and no console, a store nobody can write to
is a guard nobody can pass, which is safe and is also a surface that answers
`401` to everyone. Two things about it are the core's and are stated rather
than assumed. **It requires no scope**: the schema has no vocabulary for one,
so *every* active key in the store passes — including one an administrator
minted with a narrow scope for another purpose — because `nil` is "no
requirement" to the core's scope check, not "no scope". The console is the
store's other consumer, so a key minted there for any purpose is a tools key
here all the same; this is the sentence to remember when minting one. **And
its refusal is a bare `text/plain 401
unauthorized`** for every reason alike — no key, an unknown, revoked or expired
one, a caller outside the IP allowlist — where the reference answers an
`{error, code}` envelope with five distinct codes and a `403` for a blocked IP.
Registered as `tools-api-key-refusal-is-the-cores-bare-401`; a client must
treat any `401` from these routes as the whole family and not parse the body.

**`session`** — the adapter's own session guard, the same one
`GET <prefix>/sessions` sits behind: a bearer access token or the access-token
cookie, verified through the core, with the principal put on the request so
that a `track` body naming no `userId` is attributed to whoever made the call.
A cookie caller is also held to the **CSRF double-submit**, exactly where the
reference holds it — inside its auth middleware (`auth.middleware.ts:33-41`) —
so a cookie-authenticated `POST` with no matching `X-CSRF-Token` is
`403 CSRF_INVALID` on both trees, and a bearer caller is exempt on both. The
core mounts the tools router outside its own CSRF chain and leaves this to the
host's middleware; this product is that host (`cmd/auth/tools.go`,
`toolsDoubleSubmit`, pinned by `TestSessionPostureDoubleSubmit`). With
`cookies.sameSite: none` a front end on another site cannot read the
`csrf-token` cookie and has to call the tools routes with the bearer token; the
loader warns about that combination.

**`session` is not the ordinary posture, and it is not the template's default,
because of who holds a session.** `POST <prefix>/register` is mounted unless
`registration.closed` says otherwise (§20; upstream
`register-route-is-always-mounted`), so on an open realm under `session`
"authenticated" means any self-registered user, and what such a user can do is
the reference's own shape, reproduced rather than narrowed:

- `GET <tools>/telemetry` is **store-wide**: `?userId=someone-else` is honoured
  and no filter returns everyone's rows (the core's `tools_telemetry.go` says
  so at length) — and the bridge (§17.2) writes every `identity.*` event into
  that store, so the rows hold the email every account was created with, both
  addresses of every email change, whatever was typed into the email field of
  every failed login, and the IP address, user agent and session id of each.
- `POST <tools>/track/{eventName}` reads `userId` from the body first and the
  principal second (`tools.router.ts:147`), so a session attributes an event to
  any user, under any name, and fires every matching outgoing webhook — the
  deployment POSTing caller-chosen content to a third party in its own name,
  under its own signature.
- `POST <tools>/notify/{target}` broadcasts to any topic.
- `GET <tools>/stream`, with the SSE function (D9c), holds the `global` topic
  on every connection, and `global` carries every tracked and bridged
  `identity.*` event as the whole telemetry record — email, IP address, user
  agent, session id — so a session watches every other user's logins **live**,
  and with a hand-written `Last-Event-ID` pages back through the event log's
  retention (a day by default), `tools.sse.replayLimit` events a connection.
  The log keeps those records for the retention, and the table's
  point-in-time recovery for 35 days ([sse.md](sse.md) §6). The SSE function's
  cold start warns about it.

Scoping the query to the caller and pinning the body's `userId` were both
considered and rejected: each is an auth semantic the reference does not have
and would silently change what a client written against the reference gets
back, and neither closes the door, since the event name and the payload stay
the caller's. So the posture is **priced** — here, in a cold-start warning
(§17.1), and in the template, whose default is `apiKey`. Choose `session` for a
deployment whose registration is closed, or whose end users are the intended
readers of each other's login history.

**`none`** — the reference's own default, asked for by name and only by name
(`auth.ToolsPublic()`; a silent block is refused, see **Unset**), and **warned
about at deploy time and at cold start**.
Priced rather than assumed, because the cost of this door is not smaller than
the admin console's, only different in kind:

- `POST <tools>/track/{eventName}` takes `userId`, `tenantId` and `sessionId`
  **from the request body** and only falls back to the principal
  (`tools.router.ts:143-147`). An anonymous caller therefore attributes an event
  to any user, and `Track` fans that attribution out to all of the sinks: it is
  persisted as that user's telemetry, it is broadcast to the SSE connections
  holding `user:<id>` and `global` (with the SSE function, §17.3), and **it fires every matching
  outgoing webhook — the deployment POSTing attacker-chosen content to a third
  party in its own name, under its own signature, with retries.**
- `POST <tools>/notify/{target}` broadcasts to any topic. Over HTTP it reaches
  the SSE channel only — the reference's route never reads `channels`, so mail
  and SMS are unreachable from the wire (§17.7) — but the topic space is open by
  construction.
- `GET <tools>/telemetry` reads every event the store holds, user ids, session
  ids, client addresses and user agents included.
- `GET <tools>/stream`, with the SSE function, is open to anyone on the
  internet at an `AuthType: NONE` URL, and its `global` topic carries every
  identity record live and on replay (the `session` paragraph above). The SAM
  template does not offer this posture.

The client address on a tracked event is not part of that price: it comes from
the configured seam and never from `X-Forwarded-For`
(`tools-track-ip-comes-from-the-configured-seam`), so an anonymous caller can
forge the *who* and not the *where from*.

**`admin`** — the tools routes behind the admin console's own guard: the value
the adapter guards `<admin>/api/*` with, built from `admin.accessPolicy` (§16.1)
or, in the legacy form, from `admin.bootstrapSecret` (`cmd/auth/tools.go`,
`toolsAccess`). A caller is whoever the console would admit — the root user or a
flagged user under `is-admin-flag`, a role or permission holder under the two
RBAC spellings, the bearer of the secret under the legacy guard — and, under
`admin.accessPolicy: open`, everyone: that guard reads no credential at all, so
the pair is `none` by another name, and the loader and the cold start warn
about it as they do about `none`. Under every other decision a self-registered
session that `session` would admit is refused here. The refusals are the
console's, not the auth router's envelope: `401 {"error":"Unauthorized"}` for
no credential, and `403 {"error":"Forbidden"}` for a bearer that is not the
secret under the legacy guard or for a signed-in user a session policy does not
admit. One more branch is the core's: under a session policy with
`admin.loginPath` set, an unauthenticated request whose `Accept` names
`text/html` — a browser opening the URL — gets `302` to
`<loginPath>?redirect=<admin mount><tools path>`, a path nothing serves, where
the reference answers `401` on every route but the console's panel
(registered: `tools-admin-login-redirect-points-into-the-admin-mount`).
`internal/config` refuses the posture without `admin.enabled`, and the
console's own rules come with it: RS-6 demands an access decision, and RS-18
refuses a session policy beside `cookies.sameSite: none`. Under a session
policy the guard reads the `accessToken` cookie as `session` does, so the
product puts the same double-submit in front of it: a cookie-authenticated
`POST` needs the matching `X-CSRF-Token` (the `csrf-token` cookie the auth
router sets), a bearer caller does not, and the cookie looked for is
`<admin.cookiePrefix>accessToken` when that knob is set. The reference's
console guard performs none, but the guard it documents for the tools router
is `auth.middleware()` (`tools.router.ts:114`), which does
(`auth.middleware.ts:33-41`); `SameSite` alone would leave a same-site origin
free to drive `track` on an administrator's cookie. The vendored console calls
no tools route, so it is unaffected. The legacy guard reads only the bearer
header and `open` reads nothing, so neither is wrapped. The SAM
template's `ToolsAuth` parameter does not offer the value (`apiKey` and
`session` only), and because that variable overrides `ConfigFile` whenever
`EnableTools` is on, a stack deployed from the template cannot reach this
posture at all; a document deployed another way sets it.
`cmd/auth/tools_test.go` `TestToolsAccessPostures` drives the console's
secret (`202`), an anonymous caller (`401`), a wrong bearer under the legacy
guard (`403`), a signed-in user `is-admin-flag` refuses (`403`) and one it
admits (`202` by bearer; by cookie `403 CSRF_INVALID` without the header and
`202` with it, also under `admin.cookiePrefix`), and the refusal with no
console mounted.

**CORS follows the reference's geometry around the mount.** The reference's
CORS layer is `router.use(...)` inside the auth router
(`auth.router.ts:512-527`) and `createToolsRouter` sets no `Access-Control`
header of its own, so a tools router mounted *beside* the api prefix — the
shape `tools.router.ts:114` documents, and this product's default — never
meets that layer, and the product's layer is kept off the mount as it is off
the admin console (§16.2, `cmd/auth/app.go` `corsExemptMounts`); mounted
*under* the prefix, as the Angular demo mounts it (`router.use('/tools', …)` on
the router served at `/api/auth`, `ng-awesome-node-auth`
`src/server/auth.routes.ts:98-99`), every request passes the auth router's
layer first, so there the tools mount stays wrapped.
`TestToolsMountFollowsTheReferenceCORSGeometry` pins both shapes. Under the
prefix an allow-listed origin therefore gets credentialed CORS
(`Access-Control-Allow-Credentials: true`) on the tools routes, and with
`tools.auth: admin` those routes take a console credential: script on an
allow-listed origin can call `GET <tools>/telemetry`, `track` and `notify`
with an administrator's cookie and read the answers — the access the console
itself is kept out of the layer to deny. Keep the mount beside the prefix
under this posture unless every allow-listed origin is trusted with the
console. A mount *above* the prefix (`/api` under `/api/auth`) is refused at
load (`internal/config` `validateMounts`), because its exemption would take
every auth route out of the layer.

**Rate limiting.** `track` has no name in `rateLimit.scope` (§14.1), and that
is a decision rather than an omission. The scope vocabulary is "the
unauthenticated, credential-guessable" flows, and `track` is neither: under
`session` or `apiKey` it is authenticated, and under `none` the threat is not a
guessable credential but an open door, which a budget of ten per minute per
subject does not close — the subject would be the body's own `userId`, which is
the attacker's to choose, so every guess would get its own budget. The limit
for `none` is the posture, and the mount: put the tools path on a private
network path or a WAF rule, or choose a guard. The tools router is also mounted
bare by the core — no rate-limit constructor is applied to it — so a scope
name would have to be honoured by a product middleware over the tools path
rather than by the adapter's slot; nothing prevents that the day a threat model
asks for it.

### 17.7 What a library caller gets that the wire does not

`App.Tools` is the `AuthTools` facade, exported. Two things are reachable
through it and not through any route:

- **`Notify`'s email and SMS channels.** The reference's `POST /notify` never
  reads `channels` (`tools.router.ts:168-176`) — multi-channel notify arrived in
  1.8.0 and the route was not extended — and the core reproduces that, so over
  HTTP every notification is SSE-only. The facade's `Mail` and `SMS` are wired
  anyway, to the same SES and SNS transports the credential routes send on
  (§5.2), so a host embedding this package sends a user mail or a text with one
  call. The quirk is also the safer shape: a `channels` array off the wire
  would let whoever gets past the guard spend the deployment's mail budget.
- **`Track` under any name.** A host that tracks its own events gets the same
  fan-out the routes get. Do not track an `identity.*` name from a host that
  also runs this product's bridge: the bridge forwards the core's events into
  `Track`, and an `identity.*` event tracked *by the host* is simply a second
  event with that name, recorded and delivered as such.

### 17.8 The three seams the blocks after D9a filled

| Block | Seam | What it replaces in `cmd/auth/tools.go` |
|---|---|---|
| D9b (landed) | `WebhookDeliverer` on SQS with a DLQ | `WebhookSender.Deliverer`, one field, behind `tools.outboundWebhooks.queueUrl`; `outgoing-webhook-delivery-races-the-response` stays for the default, unqueued configuration (§17.4) |
| D9c | `GET <tools>/stream` on a Function URL, `WithSseDistributor` — **landed** | `DisableStream` stays `true` on the auth function and is cleared on the SSE function alone (`stream.go`, `streamToolsOptions`); `WithSseDistributor` is the `dynamodb` event log. RS-14 is narrowed to `redis`, `sns` and the event log on a driver with no table, and `tools-stream-is-not-mounted-on-api-gateway` is rewritten rather than retired: the route still answers `404` behind API Gateway (§17.3) |
| D9d | `InboundScriptRunner` as its own Lambda — **landed** | `ScriptRunner` is `LambdaScriptRunner` when `scriptRunnerFunction` is named; RS-15 and `inbound-webhooks-are-refused-without-a-runner` are narrowed to a route with no runner rather than retired (§17.5) |

## 18. Two worked postures

**Mail through SES, templates from the artifact.** Every key that is not
`email.*` here is load-bearing: `stores.enable.templates` needs a driver that
backs a template store (§5.3), and the `stores` block has to name that driver,
because the default is `memory` and rule RS-12 refuses it in production.

```json
{
  "schemaVersion": 1,
  "deployment": {"environment": "development", "publicUrl": "https://auth.example.com"},
  "email": {
    "siteUrls": ["https://app.example.com"],
    "mailer": {"endpoint": "https://unused.invalid", "from": "no-reply@example.com", "fromName": "Example"},
    "templatesDir": "/var/task/templates"
  },
  "stores": {"driver": "memory", "enable": {"users": true, "sessions": true, "tokens": true, "templates": true}}
}
```

For production today, drop `templatesDir` and `stores.enable.templates`, keep
`stores.driver: dynamodb`, and the built-in `en`/`it` templates render.

**Every credential posted to a receiver you own.** A production document: no
mailer block at all, so nothing is sent through SES or SNS, and the
email-changed notice and the account-linking mail are not sent either. The
`stores` block is what makes it a production document rather than a refusal —
the default driver is `memory`, which RS-12 forbids in production.

```json
{
  "schemaVersion": 1,
  "deployment": {"environment": "production", "publicUrl": "https://auth.example.com"},
  "email": {
    "siteUrls": ["https://app.example.com"],
    "deliveryWebhook": {
      "url": "https://hooks.example.com/auth-delivery",
      "timeoutMs": 2000,
      "secret": {"secretsManager": "awesome-auth/prod/delivery-webhook"}
    }
  },
  "stores": {
    "driver": "dynamodb",
    "connection": {"tableName": "awesome-auth", "region": "eu-west-1"},
    "enable": {"users": true, "sessions": true, "tokens": true}
  }
}
```

## 19. `http.originVerify.*` — only the front door may call the origin

Both functions are reached through hosts nobody can make private from inside
the stack: the auth function through its execute-api URL, the SSE function
through a Function URL with `AuthType: NONE` (§17.3.3). Whatever a deployment
puts in front of them — a CloudFront distribution, a WAF rate rule, an edge
allow-list that routes only the auth routes it uses and blocks
`POST <prefix>/register` — is advice for as long as the origin answers anyone
who calls it by its own name.

This block closes that. The front door adds a header holding a shared secret
to every request it forwards — a CloudFront origin custom header — and with
`http.originVerify.secretArn` set, both functions refuse every request that
does not carry it, before anything else in the binary sees the request. It is
off by default, and off changes nothing: no secret is read and no request is
refused.

| Knob | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `http.originVerify.secretArn` | Secrets Manager secret ARN, optionally `#<jsonKey>` | empty — the check is off | `AWESOME_AUTH_HTTP_ORIGIN_VERIFY_SECRET_ARN` | `OriginVerifySecretArn` |
| `http.originVerify.header` | HTTP header name | `X-Origin-Verify` | `AWESOME_AUTH_HTTP_ORIGIN_VERIFY_HEADER` | `OriginVerifyHeader` |
| `http.originVerify.exemptHealthz` | boolean | `false` | `AWESOME_AUTH_HTTP_ORIGIN_VERIFY_EXEMPT_HEALTHZ` | `OriginVerifyExemptHealthz` |

`secretArn` is the switch, and it is a pointer rather than a secret-valued knob
(§3): the binary reads the secret itself, under two rotation labels and on an
interval, which a `{"secretsManager": …}` reference resolved once at cold start
cannot do. What is refused at start:

- `header` or `exemptHealthz` written — in the document or the environment, at
  any value, the default included — without `secretArn`. A header that checks
  nothing is the misconfiguration an operator cannot see from outside.
- A `secretArn` that is not a Secrets Manager secret ARN. An ARN and not a
  name, because the template scopes the role's read to it, and because the
  secret is read in the region the ARN names. Give the **full** ARN, with the
  six-character suffix Secrets Manager appends to the name (`…:secret:name-AbCdEf`):
  a partial ARN passes this check, but the role's statement names it verbatim,
  so IAM denies the read and the cold start refuses — closed, but with an
  `AccessDenied` rather than this message.
- A `header` that is not a valid header name, or that names a header the auth
  surface reads — `Authorization`, `Cookie`, `Origin`, `Referer`,
  `Content-Type`, `X-CSRF-Token`, `X-Api-Key`, `X-Auth-Strategy`,
  `X-Correlation-Id`, `X-Forwarded-For`, `X-Forwarded-Proto`, `Last-Event-ID`,
  `Accept`, `User-Agent`, and the framing headers — and the headers a proxy or
  the platform sets, which a handler, a log line or the language negotiation
  may read: `Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Real-IP`,
  `X-Amzn-Trace-Id` and `Accept-Language`. The check removes its header from
  every request, so naming one of those would take it from every route.
- A secret whose `AWSCURRENT` value cannot be read, or is not usable: shorter
  than 32 characters once trimmed (RS-1's floor), or holding anything outside
  visible ASCII. The cold start fails with the knob's path and the reason,
  never the value — a deployment that would answer `403` to every request, the
  front door's included, is a failed deployment and not an outage.

### 19.1 What a request meets

The check is the **outermost** handler on both functions: on the auth
function before the event-context carrier, the access log, the CORS layer and
the rate limiters; on the SSE function outside its path gate too, so the
Function URL is held to the same front door as the execute-api URL.

- A request is admitted when it carries **exactly one** value of the header,
  equal — after trimming the whitespace HTTP allows around a value — to the
  secret's `AWSCURRENT` or `AWSPREVIOUS` value. The comparison is between
  SHA-256 digests with a constant-time compare, against both values every time,
  so neither its duration nor an early exit says how close a guess was.
- Two values are refused whatever they hold. API Gateway and Function URLs join
  a repeated header into one comma-separated value, and a value that arrived
  beside another is not one the front door set alone.
- A refusal is a **bare `403`**: no body, no `Content-Type`, no `Vary`, no CORS
  header, no cookie, and no access-log line, the same for a missing, repeated
  or wrong header. That is the registered deviation
  `origin-verify-refusal-is-a-bare-403`.
- **CORS preflights are refused too.** An `OPTIONS` a browser sends by itself is
  still a request that did not come through the front door; it reaches the CORS
  layer only with the header, which a front door adds to every request,
  preflights included.
- **`GET /healthz` is checked like any route** unless `exemptHealthz` is `true`,
  which answers `GET` and `HEAD /healthz` without the header and nothing else.
  Keep it off unless a health checker calls the origin directly: an origin that
  answers the probe to anyone tells anyone the stack is there.
- An admitted request reaches the routes **with the header removed**, so no
  route, guard, script runner or log line behind the check can read it. The
  default name is on the logging deny-list (`cmd/auth/logging.go`), and a
  renamed header is added to it for that deployment at cold start.

### 19.2 Wiring a front door

1. Create the secret, with a value nobody types:

   ```bash
   aws secretsmanager create-secret --name auth/origin-verify \
     --secret-string "$(openssl rand -hex 32)"
   ```

2. Add an origin custom header to every origin of your distribution that points
   at this stack — the execute-api domain, and the SSE function's Function URL
   if you route the stream — named as `http.originVerify.header` and holding the
   secret's value. Anyone who can read the distribution's configuration
   (`cloudfront:GetDistributionConfig`) can read the value, as with any custom
   header; keep that permission as narrow as the secret's own.
3. Deploy the front door first, then the function with `secretArn` set. The
   other order refuses every request until the front door catches up; this one
   costs nothing, because a function with the check off ignores the header.
4. Set `AWESOME_AUTH_LOG_LEVEL=debug` while wiring it if requests are refused:
   each refusal then writes one line with the reason (`missing`, `repeated`,
   `empty` or `mismatch`), the method and the path — never the value.

**Not with this stack's own distribution.** `EnableCloudFront` builds a
distribution that does not add the header; giving it the value would need a
rotation story of its own for a value CloudFormation resolves once, at deploy
time. With both on, every request through it would be refused, so the Rule
`OriginVerifyAndCloudFrontAreExclusive` refuses the combination at changeset
time. A `ConfigFile` that sets `http.originVerify.secretArn` beside
`EnableCloudFront` is not visible to the Rule, and fails the same way at run
time.

### 19.3 Rotating the secret

The check accepts the secret's `AWSPREVIOUS` value beside its `AWSCURRENT`
one, and re-reads both every **five minutes**, so a rotation needs no flag day
and no redeploy:

1. Put a new value. `AWSCURRENT` moves to it and `AWSPREVIOUS` to the value the
   front door is still sending:

   ```bash
   aws secretsmanager put-secret-value --secret-id <arn> \
     --secret-string "$(openssl rand -hex 32)"
   ```

2. **Wait at least five minutes.** Every warm execution environment re-reads
   the secret within one interval of being asked to serve; a new one reads it
   at cold start. A front door switched early is refused by an environment
   that has not re-read yet, for the rest of its interval.
3. Switch the front door to the new value.
4. Do not rotate again until step 3 is done everywhere: after the next
   rotation the old value is neither current nor previous.

**Rotating because the value leaked takes two rotations.** After the first,
the leaked value is the secret's `AWSPREVIOUS` and is still accepted. Once the
front door sends the new value everywhere, rotate again: the leaked value then
holds neither label, and every environment stops accepting it within five
minutes **of its next successful read**. That condition matters: an environment
whose refreshes fail keeps accepting what it read last, the leaked value
included, for as long as they fail. During an incident, keep the execution
role's `secretsmanager:GetSecretValue` (and the KMS key's decrypt) on the
secret, rotate to a value that passes the refusals above, and watch for the
`ERROR` below; if in doubt, publish a new version of the functions, which
starts every environment cold.

`AWSPENDING` is never accepted. A rotation function that moves the front door
must do it after its `finishSecret` step, not in `setSecret`, or the front door
sends a value the function does not accept yet.

A refresh that cannot read the secret — a throttle, a revoked permission —
keeps the values already read in force, writes a warning, and tries again
after 30 seconds rather than on every request. It never widens what is
accepted, and never empties it. A rotation to a value that is not usable
(§19, the refusals above) is a failed refresh too: the warning names the
reason and the old values stay. From the third failure in a row — a minute and
a half of retries — the line is logged at `ERROR` instead, with
`consecutiveFailures`, so an alarm on it (a CloudWatch metric filter on
`"level":"ERROR"` and `origin verification`) fires while a rotation is still
waiting on it; the next successful read resets the count.

### 19.4 What it costs

- One `GetSecretValue` pair per execution environment at cold start, and one
  more per five minutes while the environment is serving: at most 576 calls a
  day for an environment that serves around the clock, about USD 0.09 a month
  at USD 0.05 per 10,000 calls, plus USD 0.40 a month for the secret. An idle
  environment reads nothing, and a request without the header never triggers a
  read.
- A refused request is one invocation and nothing else: no store read, no
  limiter write, no log line. It does not stop anyone invoking the function —
  only reserved concurrency bounds that — but it gives them nothing for it.

### 19.5 What the cold start says

```json
{"level":"INFO","msg":"origin verification on: a request without the front door's header is refused before any route","path":"http.originVerify","header":"X-Origin-Verify","previousAccepted":true,"healthz":"refused like every other path without the header","refreshInterval":"5m0s","refusal":"403 with no body, before CORS, the access log and every route"}
```

`previousAccepted: false` means the secret has never been rotated, or that its
previous value is not usable — in which case a warning line says why. Neither
the ARN nor any value is ever written.

### 19.6 Machine callers on the internal admin API

The check runs on every request the function receives, whichever API delivered
it, so a machine caller on `AdminMachineApi` (§16.9) is held to it too: with
`http.originVerify.secretArn` set, it sends the header holding the secret's
current value — reading it with `secretsmanager:GetSecretValue`, granted by its
own role — and is refused with the bare `403` otherwise, before the guard ever
sees its IAM identity. The cold start's `admin machine access` line says when
that is so.

That puts the front door's secret in a second place, where whoever holds it can
reach this origin past the front door; exempting a request that arrived on the
internal API with an IAM caller is the alternative, and changes what this check
promises. Which of the two to run is an open decision of the check's owner;
§16.9 sets out both, and the first is what is built.

## 20. `registration.closed` — an invite-only realm

| Path | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `registration.closed` | boolean | `false` | `AWESOME_AUTH_REGISTRATION_CLOSED` | `ClosedRegistration` |

The reference mounts `POST <prefix>/register` only when its host passes an
`onRegister` hook (`auth.router.ts:712-715`); this product ships registration,
so the hookless deployment is this switch — the core's
`HTTPConfig.ClosedRegistration` since `awesome-go-auth` `v0.14.0`. With it on:

- `POST <prefix>/register` is not mounted and answers the router's `404`, in
  both delivery modes, with no session and no account;
- `GET <prefix>/ui/config` answers `features.register: false`, so the hosted
  login page hides its sign-up link (the `<prefix>/ui/register` page itself is
  still served, as the reference serves it without a hook, and its form posts to
  the route that is gone);
- the served OpenAPI document leaves the path out.

Nothing else closes: every other route answers as it did.

**No route creates an account on a closed realm.** The reference's admin router
has no user-creating route and the core reproduces it, so neither the console
nor a machine caller on it (§16.9) can create one — they list, flag, promote and
delete. On a closed realm accounts come from outside the HTTP surface:
`cmd/migrate cognito` imports them from a Cognito pool (with
`stores.migration.mode` at `import-only`: dual-read is refused here, see below); an OAuth callback narrowed
with `oauth.provisioning.allowedEmailDomains` and `requireVerifiedEmail` provisions
whoever the provider vouches for at your own domains (see below — and not on a
realm with `twoFactor.required`, where providers are refused); or a provisioning
tool of your own writes them through the store
(`internal/store/dynamodb`, the way `cmd/migrate` does) — enrolling their
second factor there too when `twoFactor.required` is on and
`twoFactor.enrolOnLogin` is off (§7.1). **Creating accounts over HTTP is not
supported yet:** an invitation service calling the auth API needs an invitation
route in the core's admin API, which would close the gap upstream.

An earlier revision of this section suggested the opposite shape for such a
service — leave this switch off and put an `AWS_IAM`-authorized route for
`POST <prefix>/register` on the public API in front of the function. **That
advice is withdrawn.** The function serves percent-encoded spellings of the
path: `POST /auth/%72egister` and `/auth/re%67ister` register an account exactly
as `/auth/register` does, because the router decodes the path before matching
it. The patch therefore holds only if API Gateway routes every such spelling to
the IAM route too, and that has not been verified on a deployed stack; if it
matches the encoded path, they fall to the unauthenticated `/{proxy+}` route and
register anyone. It would also be the one IAM route on the public API, which
§16.9 and the template otherwise keep free of them. A deployment that already
runs the patch should verify on its own stack that each percent-encoded
spelling of the register path is refused before the function — or block them at
the edge on the URL-decoded path — and otherwise close the realm with this
switch and provision through the store.

**The OAuth callback is the other sign-up door.** It creates an account for any
provider identity no account holds whenever `oauth.provisioning.autoCreate` is
on, which is its default (§8.2). So a closed realm with a provider configured is
**refused at start (RS-19)** unless the callback is closed too —
`oauth.provisioning.autoCreate: false`, which signs in only accounts that already
exist or match — or narrowed to the "sign in with your company account" realm,
which takes **both** `oauth.provisioning.allowedEmailDomains` and
`oauth.provisioning.requireVerifiedEmail: true`. The domain list alone is not
enough: the core matches it on the address the provider asserts, so with
verification off — its default — a provider that reports
`stranger@your-domain` as unverified signs a stranger up, and RS-19 refuses
that shape too, naming `requireVerifiedEmail`. With both it loads, with a
warning naming the domains it lets in, and the list is then exactly as strong
as the provider's verification of an address there; a provider that sends no
`email_verified` claim at all is refused outright, so this realm suits a
provider that asserts it (Google does). With no provider configured
`autoCreate` is a default nothing reads, and nothing is refused. The SAM
template refuses the same combination at changeset time when no `ConfigFile` is
supplied (Rule `ClosedRegistrationRefusesOAuthSignUp`), since nothing in it can
turn `autoCreate` off or set a domain list.

**Dual-read is a third sign-up door, and a closed realm refuses it (RS-21).**
With `stores.migration.mode: dual-read` a lookup that misses the local store
falls through to the migration source and creates the local account on the
spot (`internal/store/migrating`), and the lookup is made by unauthenticated
routes: a `POST <prefix>/login` or `/forgot-password` naming any address the
pool holds provisions it, and the reset mail then goes out as for any account.
The pool's own state is not read on the way — a user disabled or unconfirmed in
the pool is provisioned like any other — and a pool that allows self sign-up
would make its sign-up this realm's for as long as the mode stayed on. So
`registration.closed` beside `dual-read` does not start, with the remedy named:
run `cmd/migrate cognito` to completion and keep the mode at `import-only` (its
default), or leave the realm open for the migration window if accounts are meant
to arrive from the pool on first use. An inactive block (no
`stores.migration.source`) is not refused, since its mode reads nothing. The SAM
template refuses the same at changeset time (Rule
`ClosedRegistrationRefusesDualRead`); it does not step aside for a
`ConfigFile`, because both knobs reach the function as environment variables,
which beat the document. `cmd/migrate` itself imports every record with an
email, whatever its pool state, as it always has: it runs with the operator's
credentials and not over HTTP, so what it imports is the operator's choice, and
skipping disabled or unconfirmed pool users there is a separate change.

A front door that blocks `POST <prefix>/register` at the edge is still worth
keeping as a second layer, and before this switch it was the only one.

## 21. `invitations.*` and `admin.revealInvitationToken` — staff invitations

awesome-go-auth v0.15.0 adds the invitation flow (core deviation
`invitations-are-an-addition`); this block switches it on. Off by default, and
off mounts nothing.

| Key | Env | SAM parameter | Default | Effect |
|---|---|---|---|---|
| `invitations.enabled` | `AWESOME_AUTH_INVITATIONS_ENABLED` | `InvitationsEnabled` | `false` | hands the core the driver's `InvitationStore`: `POST`/`GET <admin>/api/users/invitations`, `DELETE <admin>/api/users/invitations/{id}`, and the public `POST <prefix>/invitations/accept` |
| `invitations.ttl` | `AWESOME_AUTH_INVITATIONS_TTL` | `InvitationsTtl` | `72h` | how long a token is honoured (`WithInvitationTTL`); at most `30d` |
| `invitations.reinvite` | `AWESOME_AUTH_INVITATIONS_REINVITE` | `InvitationsReinvite` | `false` | a still-pending address may be invited again: `200`, a fresh token, the earlier ones retired (`WithInvitationReinvite`) |
| `admin.revealInvitationToken` | `AWESOME_AUTH_ADMIN_REVEAL_INVITATION_TOKEN` | `AdminRevealInvitationToken` | `false` | the invite answer carries `token` and `acceptUrl` (`AdminOptions.RevealInvitationToken`) |

### 21.1 Refusals

The loader refuses, at cold start:

- `invitations.enabled` without `admin.enabled` — the invite route is on the console;
- `invitations.enabled` behind `admin.accessPolicy: open`. That console admits
  every request with no credential, so anyone could invite a mailbox of their
  own with the role they name, accept the invitation and sign in. That is
  self-registration with a chosen role, which `registration.closed` would not
  close. The template does not offer `open`, so this refusal concerns
  `ConfigFile`;
- `invitations.enabled` with `resourceServer.enabled` — no credential route is mounted there;
- `invitations.enabled` with no `email.mailer`, no `email.deliveryWebhook` and no `admin.revealInvitationToken` — the invite route would answer `501` to every call;
- `admin.revealInvitationToken` beside `email.mailer` or `email.deliveryWebhook` — the core mails the token and ignores the flag, and a deployment that mails tokens must never hand them to an HTTP caller;
- `admin.revealInvitationToken` or `invitations.reinvite` while `invitations.enabled` is off;
- `invitations.ttl` above `30d`, or one that is not a positive span (RS-9).

The first-user console policy is already refused on every driver (RS-17), which is
the one policy the core's invite route also refuses.

It warns, without refusing, about `invitations.enabled` under
`twoFactor.required` without `twoFactor.enrolOnLogin`. No invitee can reach a
session alone there (§21.4), but an operator can still enrol each one out of
band after it has accepted.

The SAM template refuses the same configurations earlier, at changeset time,
wherever its parameters decide them alone. A refusal at cold start takes every
route of the realm down, login included, until a rollback.

- `InvitationsTtl`'s pattern admits a whole number of minutes, hours or days
  from `1m` to `30d`, written without a leading zero, or empty.
- The Rules `InvitationsRefuseResourceServer` and `RevealRefusesASender` refuse
  their pairs whatever `ConfigFile` says, because the variables they read beat
  the document.
- With no `ConfigFile`, the Rules `InvitationsNeedTheConsole`,
  `InvitationsNeedADelivery`, `RevealNeedsInvitations` and
  `ReinviteNeedsInvitations` refuse the rest. With one, they step aside: the
  document may supply what the parameters leave out, and the loader decides.

The open console has no Rule, since the template does not offer `open`. The
`twoFactor.required` warning has none either, since it refuses nothing.

### 21.2 Delivery

The invitation travels by the transport the other credential mails take:
the delivery webhook (`kind: "invitation"`, the `InvitationDelivery` body) when
`email.deliveryWebhook.url` is set, otherwise the mailer, rendering the
reference's `invitation` template (a template store's override wins) with the
link `<base>/invitations/accept?token=…`. **No page ships for that path**: the
front end that owns the accept form serves `GET` on it and posts
`{token, password}` to the route, as it does for `/reset-password`. Neither
transport is withheld under `twoFactor.required`.

**What the delivery webhook receives.** Each invitation is one `POST` with the
§5.4 envelope: `X-Webhook-Event: delivery.invitation`, a fresh
`X-Webhook-Delivery` UUID, `X-Webhook-Timestamp`, and `X-Webhook-Signature:
sha256=<hex HMAC-SHA256 of the exact body>` keyed by
`email.deliveryWebhook.secret`. The body below is shown indented. On the wire it
is compact, and the signature covers those exact bytes.

```json
{
  "kind": "invitation",
  "delivery": {
    "invitationId": "inv_a0f396d7daee2d62e9a4ab864007656a",
    "userId": "usr_10e90e943ef4fe8559d3074dcbb957be",
    "tenantId": "",
    "email": "new.staff@example.test",
    "role": "staff",
    "metadata": {"team": "ops"},
    "token": "mKNd-8u6Y7hpOy67Z6lEbY5QGX5d7AULMDyQDir2_AY",
    "expiresAt": "2026-11-23T14:55:22.902722Z",
    "linkBase": "https://auth.example.test/auth",
    "lang": "it"
  }
}
```

| Field | What it carries |
|---|---|
| `invitationId`, `userId` | the invitation and the pending account it reserves, as the invite answer names them; `invitationId` is what `DELETE <admin>/api/users/invitations/{id}` revokes |
| `tenantId` | the account's tenant, `""` when there is none; always present |
| `email` | **the recipient**: the invited address as the core stores it, trimmed and lower-cased |
| `role`, `metadata` | what the invitation was created with, for a message that mentions them; each is left out when empty |
| `token` | the single-use credential `POST <prefix>/invitations/accept` takes, in plaintext, 43 base64url characters. The store keeps only its SHA-256, so this request is the only place the token exists. A receiver must not log it |
| `expiresAt` | when the token stops being honoured: `invitations.ttl` after the invitation was created, and the same instant as the invite answer's `expiresAt`. RFC 3339 with fractional seconds, in the function's zone, which is UTC on Lambda. The token is honoured strictly before it |
| `linkBase` | the base the link is built on, resolved as every emailed link is (§5.1). A machine caller sends no `Origin`, so for one it is the first `email.siteUrls` entry, or `deployment.publicUrl` without one, followed by `http.apiPrefix` (and `/ui` under `ui.enabled`). It is left out when no site URL is known |
| `lang` | the invite body's `emailLang` exactly as sent, left out when the call sent none. `email.mailer.defaultLang` belongs to the mailer and is not applied here, so the receiver picks the default language |

**There is no link field.** The link the mailer would send is
`<linkBase>/invitations/accept?token=<token>` (`auth.InvitationURL`). That path
is the accept route itself, which takes only `POST`. A receiver that writes its
own mail therefore points the link at the page of its front end that owns the
accept form, carrying the token. That page then posts `{token, password}` to
`POST <prefix>/invitations/accept`.

**The answer is the delivery.** Any 2xx answer means the invitation was
delivered. Anything else fails it: another status, a transport failure, or no
answer within `email.deliveryWebhook.timeoutMs`. The invite route then answers
`502 "Invitation could not be delivered"`, revokes the invitation and removes the
account the call created, so the call can simply be repeated. A failed
re-invitation keeps its account and leaves the earlier tokens working. If the
invitee accepted in between, the account is kept. Nothing is retried. A
receiver should therefore answer 2xx only once it owns the message, for example
when it has queued it or handed it to its relay, and it should answer within
the timeout. Each request is a distinct invitation with its own token. A
re-invitation (`invitations.reinvite`) is a new request, and it retires the
earlier tokens once it is delivered.

`TestInvitationTravelsByTheDeliveryWebhook` and
`TestInvitationWebhookFailureUndoesTheInvitation` (`cmd/auth/invitations_test.go`)
pin this payload and this contract. The first fails if a later core adds a key
to the body before this table describes it.

### 21.3 `admin.revealInvitationToken` — the risk

Accepting an invitation marks the address verified on the strength of the token
having reached that mailbox. With the flag on, the token reaches whoever called
the admin API instead — a machine principal, its logs, the channel it forwards the
link through — and that caller can activate the account. Use it only for a back
office that delivers the token to the invited mailbox itself and keeps it out of
logs; the loader warns whenever it is on.

### 21.4 The staff realm

`registration.closed` + `twoFactor.required` + `twoFactor.enrolOnLogin` +
`invitations.enabled` + `admin.machineAccess.iam.principals`: the back office
invites on an IAM-signed request, the invitee accepts and receives
`403 2FA_SETUP_REQUIRED` with an enrolment token, enrols TOTP through
`/2fa/setup` and `/2fa/verify-setup`, and only then holds a session.
`cmd/auth/invitations_test.go` drives exactly this on both drivers. With the
delivery webhook as the sender, `TestInvitationTravelsByTheDeliveryWebhook`
drives it on the memory driver.

**`twoFactor.enrolOnLogin` is the part that cannot be dropped.** Without it the
acceptance still spends the token, sets the password and answers
`403 2FA_SETUP_REQUIRED`, but no route accepts that `tempToken`, and every later
login answers the same. Each invitee then waits for an operator to enrol a
factor out of band. Enrolling one *before* acceptance does not help: the core
activates only an account with no password and no factor, so the acceptance
spends the token and answers `401 INVALID_INVITATION`. The loader warns about
this combination (§21.1). With `enrolOnLogin` the first enrolment is trust on
first use, as §7.2 describes. Here, holding that trust means holding the
single-use token that was sent to the invited mailbox.

### 21.5 Storage (DynamoDB)

`internal/store/dynamodb/invitations.go`: `INV#<id>`/`INV` (the record; the
token's SHA-256, never the token), `INVTOKEN#<hash>`/`INVTOKEN` (pointer),
`INVUSER#<userId>`/`INV#<id>` (one item per pending invitation, read with
`ConsistentRead`), and the sparse GSI1 partition `INVITATION` for the listing.
No new IAM action is needed.

**A pending invitation carries no `ttl`**, expired or not: DynamoDB TTL never
reaps one. It stays listed (as expired), revocable and reserving its account —
passwordless, unverified, out of `/forgot-password`'s reach — until it is
revoked, which is the core's contract. Reaping it would leave that account with
nothing that lists, revokes or re-invites it. The transaction that ends an
invitation — the acceptance or the revocation — deletes the pointer and the
membership item and gives the record a `ttl` 30 days
(`Options.InvitationRetention`) past its expiry or its end, whichever is later;
after that sweep a second revocation answers `404` instead of `409`, as the
core's memory store does a day after an invitation ends.

Abandoned invitations are therefore bounded by revoking them, never by waiting:
a back office that wants offers to lapse sweeps the listing and calls
`DELETE <admin>/api/users/invitations/{id}` for the expired ones, which removes
each untouched account with its invitation.


### 21.6 Rate limiting the accept route

`POST <prefix>/invitations/accept` is public, and it stays mounted under
`registration.closed`. It is outside the default `rateLimit.scope`, like its
sibling `/reset-password`. Name `accept-invitation` there (§14.1) to key it by
client address. Its token has 256 bits, so the budget bounds a flood from one
address, not a guess. A call with a bad token still costs a decode, a SHA-256
and a consistent read of the table. The SAM template has no parameter for the scope,
so a stack sets it in its `ConfigFile` and keeps the default names it wants
beside the new one, for example
`"rateLimit": {"scope": ["login", "forgot-password", "magic-link", "sms-code", "2fa-verify", "accept-invitation"]}`.
`TestAcceptInvitationIsLimitedByClientAddress` covers this. Once an address has
spent its budget it is answered `429`, and an invitee at another address still
accepts.

## 22. `security.forgotPassword.minResponseMs` and `sessions.revokeOnPasswordReset` — the password reset

| Path | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `security.forgotPassword.minResponseMs` | integer 0–5000 (`0` is off) | `0` | `AWESOME_AUTH_SECURITY_FORGOT_PASSWORD_MIN_RESPONSE_MS` | — |
| `sessions.revokeOnPasswordReset` | boolean | `false` | `AWESOME_AUTH_SESSIONS_REVOKE_ON_PASSWORD_RESET` | — |

Two options of `awesome-go-auth` `v0.16.0`, both off by default, which is how
every earlier release answered. Neither has a SAM parameter: set them in the
`ConfigFile`, or through the variable. A resource server mounts neither route,
so the cold start reports either key there as unwired, and the loader's
warnings about them below stay silent there.

### 22.1 `security.forgotPassword.minResponseMs` — one answer time for every address

`POST <prefix>/forgot-password` answers every address with the same status and
body, but not in the same time: a known address is answered once its mail has
been handed to the sender (since `v0.16.0` the token is stored only after a good
send), the others right after the lookup, so the time alone says which
addresses have accounts. The core's `Config.ForgotPasswordMinResponseTime`
(`auth.WithForgotPasswordMinResponseTime`) holds every answer — a mail sent, an
unknown or invitation-reserved address, a failed send, a failed store — until
this many milliseconds have passed since the request reached the core. A body
refused before that (`400`, `413 BODY_TOO_LARGE`) is not held.

```json
{"security": {"forgotPassword": {"minResponseMs": 2500}}}
```

**It hides the difference only above the slow branch's worst case.** An answer
that already took longer is not held further, so the floor has to exceed the
account lookup, the delivery and the token write. With `email.deliveryWebhook`
the delivery is bounded by its `timeoutMs` (§5.4), and the loader warns when the
floor is below that timeout plus 250 ms, its estimate of the lookup and the
write, and names the lower timeout the floor would cover, and the floor that
would cover the timeout when the 5000 ms ceiling allows one (at the webhook's
default `timeoutMs`, 5000, it does not: lower the timeout). Behind
`email.mailer` (SES) the send has no deadline of its own here, only the
invocation's, and the loader says so whenever the floor is on: size it
comfortably above the SES latency you see, or deliver through the webhook,
whose timeout the floor can be sized against. The floor reaches neither
`/magic-link/send` nor `/sms/send`, whose known and unknown addresses differ in
time the same way, and it does not hide the status: a store write that fails
after a good send still answers `500`.

**What it costs, and what has to come with it.** Every request on the route,
an unknown address's included, lasts at least the floor inside a Lambda
invocation, which bills the time and keeps an execution environment for it: the
route needs its request rate times the floor in concurrency, and a burst of
anonymous requests takes capacity the other routes share. `rateLimit` does not
bound that — under `keyBy: email` every new address is a budget of its own
(§14.2) — so **put a per-client limit in front of the route** (a WAF rate-based
rule at the edge) **or a ceiling on the function**
(`ReservedConcurrentExecutions`) before turning it on. The loader repeats that
at every start while the floor is on.

The ceiling, 5000 ms, is half the template's default function `Timeout` (10 s)
and below its `DurationAlarmThresholdMs` (8000), which a floor near it would trip
on ordinary traffic. To hide a slower delivery, lower
`email.deliveryWebhook.timeoutMs` rather than raising the floor. The core ends
the hold 100 ms before the invocation's deadline, and the send and the store
behind the answer are bounded by the same moment, so no branch answers after
it. A negative value is refused, as the core refuses it.

### 22.2 `sessions.revokeOnPasswordReset` — a reset ends the account's sessions

The core's `Config.RevokeSessionsOnPasswordReset`
(`auth.WithRevokeSessionsOnPasswordReset`; the core deviation
`reset-password-can-revoke-sessions`). Off, a successful
`POST <prefix>/reset-password` changes the password and leaves every session
alive, as the reference does. On, once the new password is stored:

- every session of the account opened before the reset is revoked: its refresh
  token answers `401 SESSION_REVOKED`; an access token already issued is
  refused at once under `sessions.checkOn: allcalls` and lives until it expires
  under `refresh` or `none`, which read no session on a protected request;
- an OIDC authorization code minted with the old password is refused at
  `/token` (`invalid_grant`): the code carries a fingerprint of the password its
  login proved (`AuthCode.Credential`, which the DynamoDB store keeps on the
  code's item);
- a store account's console token from `POST <admin>/login` is refused at its
  next console request, and a password login that proved the old password and
  opens its session after the reset gives the session up;
- what it does not end: a step-up `tempToken` minted before the reset (five
  minutes), and an ordinary access token on the console, which reads no session
  (§16.2). Nor, under a Cognito migration with `stores.migration.clientId` set
  (§13), a login whose own migration write lands after the reset: that write
  restores the old password and the login keeps its session, with or without
  the option; the person resets again.

**Under `sessions.checkOn` `refresh` or `none` an access token outlives the
reset.** The revocation ends the refresh tokens at once, but those postures read
no session on a protected request, so an access token issued before the reset
works until it expires (`security.jwt.accessTokenTtl`, 15 minutes by default).
The loader warns at every start while the key is on under either posture. If
the window matters, set `sessions.checkOn: allcalls`, or shorten the
access-token lifetime to the window you accept.

Turning it on refuses, once, an authorization code not yet redeemed and a store
account's console token minted before it: they carry nothing to check, and the
holder signs in again. A revocation the store refuses fails the reset with the
generic `500` after the password has changed; the link has been consumed by
then, so the person asks for a new one and resets again.

**It needs a store that can end every session of an account.** The loader
refuses the key under `STORE` on a driver that cannot (`postgres`). The memory
driver can: its session store is the core's, whose listing is complete. The
DynamoDB driver can since this release, through `auth.UserSessionRevoker`; its
listing could not do it, because it is read from GSI1, which is eventually
consistent, and refuses past `MaxSessionsPerUser`.

**How DynamoDB does it: the account's session epoch.** Each account has a
counter, one item `USER#<t>#<u> / EPOCH` in its own partition, that a revoking
reset raises with one `UpdateItem`. A new session reads it, consistently, and
carries it as a stamp; wherever a session is read — the refresh, the lookup by
id behind `checkOn: allcalls`, the account's and the console's listings — one
stamped below the account's current epoch is reported revoked, with the time of
the latest raise. The order is the store's own counter, not a clock, so a
session whose creation had returned before the reset began is always ended, one
racing the reset may be ended with it, and one opened after it lives. The
revocation is one write whatever the number of sessions, reads no index, and
has no cap. The cost is paid whether or not the key is on, because a marker
that stopped being read when the key was turned off would bring every session a
reset had ended back to life: one consistent read more per session created, one
item more in the read every refresh already makes, one read after each
rotation, and one per lookup by id — every protected request under
`checkOn: allcalls`. `docs/cost-model.md` prices it.

A refresh that read its session before the reset and rotates it after is
refused too, by a read of the epoch once the rotation has committed. If that one
read fails (a throttled or failed `GetItem`), the store logs a warning and lets
the rotation stand rather than throw away tokens already minted: the new refresh
token is refused at its first use, and the new access token lives as any other
issued before the reset does — refused at once under `allcalls`, until it
expires otherwise.

Two things to know before relying on it. Ended sessions keep their index
entries until they expire, so an account over `MaxSessionsPerUser` is still
refused by the session listing after a reset, as it was before — the reset
itself is not. And a rollback to a build that predates this one does not read
the epoch: a session a reset ended works again there, until it expires.

## 23. `sessions.emitRevokedEvents`, `sessions.revokeOthersOnPasswordChange` and `registration.checkEmail`

| Path | Type | Default | Env var | SAM parameter |
|---|---|---|---|---|
| `sessions.emitRevokedEvents` | boolean | `false` | `AWESOME_AUTH_SESSIONS_EMIT_REVOKED_EVENTS` | — |
| `sessions.revokeOthersOnPasswordChange` | boolean | `false` | `AWESOME_AUTH_SESSIONS_REVOKE_OTHERS_ON_PASSWORD_CHANGE` | — |
| `registration.checkEmail` | boolean | `false` | `AWESOME_AUTH_REGISTRATION_CHECK_EMAIL` | — |

Three options of `awesome-go-auth` `v0.25.0`, all off by default, which is how
every earlier release answered. None has a SAM parameter: set them in the
`ConfigFile`, or through the variable. A resource server mounts none of the
routes they shape, and reports each at cold start.

### 23.1 `sessions.emitRevokedEvents` — telling a verifier that a session ended

The core's `Config.SessionRevokedEvents` (core deviation
`session-revoked-events-are-an-option`). Under `sessions.checkOn` `refresh` or
`none` an access token outlives its session until it expires, and whoever
verifies it elsewhere — an API Gateway authorizer — has no way to know. With
the option, each act that ends a session publishes one
`identity.session.revoked`: a reset under §22.2, a password change under §23.2,
`DELETE <prefix>/sessions/{handle}`, `DELETE <admin>/api/sessions/{id}`, a spent
step-up budget, the claim of an unverified account, and a replayed
authorization code or refresh token. `metadata.userId` is the account;
`metadata.sessionId` is the session when there is exactly one; `data.reason`
names the act and `data.sessionIds` the sessions, at most 100 a delivery. After
an act that ends every session of an account, the list names the ones that may
still hold an accepted access token.

Subscribe the verifier to `identity.session.revoked` **and** to
`identity.auth.logout`: a sign-out keeps its own event, with the session, and
raises no second one. Since this pin `POST <prefix>/logout` raises it also when
it is made with an access token alone. A subscriber may be told of the same
session twice and should treat the second as done.

The event has a bus only with `tools.enabled` and a subscriber only with
`stores.enable.webhooks`; the loader warns, and does not refuse, without them.
Set `tools.outboundWebhooks.queueUrl` (§17.4) so that the delivery is enqueued
before the response is sent. What it costs: one telemetry row per act, and after
a reset or a password change the listing of the account's sessions. The
announcement never fails the act. It is as complete as that listing, which is
read from GSI1: a session opened a moment before the reset may be left out, and
an account over `MaxSessionsPerUser` is not announced at all (a line in the log
says so). Their refresh tokens are refused all the same; their access tokens
live to their expiry, as without the option.

### 23.2 `sessions.revokeOthersOnPasswordChange` — a password change signs the others out

The core's `Config.RevokeOtherSessionsOnPasswordChange` (core deviation
`change-password-can-end-the-other-sessions`). Off, `POST
<prefix>/change-password` leaves every session alive, as the reference does. On,
every session of the account ends but the one the request's access token belongs
to, which goes on refreshing; a password login in flight with the old password
is refused. A revocation the store refuses answers the generic `500`, the
password already changed.

It needs the same capability as §22.2 and is refused on the same driver. On
DynamoDB it is one transaction: the account's session epoch is raised and the
kept session's stamp moves with it. When the session cannot be kept — it has
ended, or another revocation wins the contention — it ends with the others, and
the person signs in again.

### 23.3 `registration.checkEmail` — refusing a malformed address

The core's `Config.CheckEmailOnRegister` (core deviation
`register-can-check-the-email-address`). On, `POST <prefix>/register` answers
`400 {"error":"Email address is not valid","code":"INVALID_INPUT"}` for an
address that is not one plain mailbox at a domain name of two labels or more,
before anything is read or stored. It checks the form alone: the domain is not
looked up, and a reserved one such as `example.invalid` passes.
