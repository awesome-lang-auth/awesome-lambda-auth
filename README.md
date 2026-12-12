# awesome-lambda-auth

The serverless-native member of the [awesome-node-auth](https://github.com/nik2208/awesome-node-auth) family: an open-source, self-hosted alternative to AWS Cognito, deployed as a stack in your own AWS account. MIT, no per-MAU pricing, no phone-home.

Unlike the other ports in the family, this is **not a language port**: it imports the auth core from [awesome-go-auth](https://github.com/nik2208/awesome-go-auth) unchanged, keeps the wire contract byte-compatible with the reference, and replaces every long-lived-process assumption with a serverless-native primitive. It is a **deployable product** (configured by file and environment, extended through webhooks and OIDC), not a library you compile against.

## Status

The stack deploys and the two official clients, unmodified, register, log in, refresh with CSRF, enrol TOTP, complete a 2FA login and revoke sessions against it. What is wired today, what is still gated, and where the work is going is tracked in [docs/PROGRESS.md](docs/PROGRESS.md).

| Area | State |
|---|---|
| Event normalisation (`internal/lambdahttp`) | API Gateway HTTP v2 and REST v1, Function URL, ALB; multi-cookie round trips tested per shape |
| Declarative configuration (`internal/config`) | JSON document + `AWESOME_AUTH_*` environment, refuse-to-start rules RS-1…RS-12 plus the product rules `PHASE` and `IDENTITY`, secrets from Secrets Manager → SSM → env |
| Stores (`internal/store/dynamodb`) | users, sessions with refresh-token families, single-use tokens, TOTP, linked accounts, pending links, on one table with TTL |
| Credential delivery (`internal/integration/aws`) | SES for mail, SNS for SMS, behind the core's sender seams; or a signed delivery webhook that takes every credential seam instead |
| Email flows (`cmd/auth/email.go`) | `email.siteUrls` resolves every emailed link per request against the allowlist it forms with `http.cors.origins`; `email.templatesDir` seeds the template store from the artifact without ever overwriting a runtime edit |
| Token claims (`cmd/auth/claims.go`) | `security.jwt.extraClaims` maps user fields and constants into every minted token; `security.jwt.claimsWebhook` asks a signed https receiver for the rest and fails the mint closed when it cannot answer |
| Second factor (`cmd/auth/twofactor.go`) | `twoFactor.appName` is the issuer an authenticator app labels a TOTP enrolment with. `twoFactor.required` makes every session prove a TOTP code — the login challenge offers TOTP alone, an account without it answers `403 2FA_SETUP_REQUIRED` — and refuses `/2fa/disable`; `twoFactor.enrolOnLogin` (off by default: trust on first use) lets that account enrol at login and opens its session when it does. Every other door is held to it: the magic-link and SMS routes answer `403 2FA_REQUIRED` in every mode, the second step included, so a phone alone never opens a session and a mailbox opens one only through forced enrolment, for an account that has not enrolled yet (the password reset still works and opens none), or by guessing an enrolled account's code, which `twoFactor.lockout` caps per account (10 wrong codes a day by default, whatever challenge or address they come from); `loginAfterLinking` answers the same, the console's own login is not served, and an OAuth provider, a root user, a bootstrap secret or an open console beside the policy refuses to start (RS-20). Since the core's `v0.21.0`, replacing or removing an account's second factor — `POST <prefix>/2fa/setup` and `/2fa/verify-setup` with an access token, `/2fa/disable`, `/add-phone` — on an account that has one asks for a factor presented within `twoFactor.changeMaxAgeMinutes` (ten minutes by default): otherwise `403 STEP_UP_REQUIRED`, and the client steps up through `POST <prefix>/2fa/step-up` and retries, or `403 REAUTHENTICATION_REQUIRED`; always on — [docs/config-reference.md](docs/config-reference.md) §7 |
| OAuth (`cmd/auth/oauth.go`) | `oauth.providers` builds the registry — Google and GitHub over the core's presets, any other name as a generic provider with its own endpoints and a declarative `profileMap` — with signed state, PKCE S256 and a redirect allowlist RS-11 refuses to start without; `oauth.provisioning` decides create, link, conflict or refuse |
| Auth surface | every route `awesome-go-auth` mounts: register, login, refresh, logout, me (now carrying `loginProvider`), sessions, password and email flows, magic link, SMS OTP, TOTP, account linking. Since the core's `v0.13.0`, `POST <prefix>/register` answers the reference's `201 {"success": true, "userId": "…"}` and opens no session, so the client logs in next, and the auth gate trusts the access token: a deleted account's token reaches `GET <prefix>/me`, which answers `404 User not found`. Since `v0.14.0` an invite-only realm closes registration with `registration.closed` — `POST <prefix>/register` answers `404` and the hosted UI hides sign-up — and RS-19 refuses it beside an OAuth callback that would still sign up anyone ([docs/config-reference.md](docs/config-reference.md) §20); blocking the route at the front door stays a sound second layer, and `http.originVerify` keeps such a block from being walked around by calling the origin directly. Refresh tokens are signed with `security.jwt.refreshTokenSecret`, not the access secret — **the upgrade that brought this signs every session out once** ([CHANGELOG.md](CHANGELOG.md), config-reference §3.1). Since `v0.20.0` a session can re-prove a second factor without a new login: `POST <prefix>/2fa/step-up` (TOTP, or an SMS code texted to the phone the session is bound to) moves the session's `mfa_at` claim to now and answers a fresh access token alone, `GET <prefix>/2fa/step-up/methods` lists the factors it may use, and the DynamoDB store records it on the session item with conditional writes that never undo a concurrent refresh or logout; `rateLimit.scope` `2fa-step-up` limits the SMS sends (core deviation `session-step-up-and-mfa-at`, [docs/deviations.md](docs/deviations.md)) |
| Identity provider (`cmd/auth/idp.go`) | OIDC issuer: JWKS, discovery, authorize, token, userinfo under the api prefix, signed by an AWS KMS asymmetric key (or a PEM), with additive key rotation and authorization codes in DynamoDB. Session tokens stay HS256 — see [docs/oidc.md](docs/oidc.md) |
| Resource server (`cmd/auth/idp.go`) | unmounts this deployment's whole credential surface, and builds an RS256 verifier for another issuer's tokens — stale-while-revalidate JWKS cache, exported as `App.ResourceServerGuard` for a host that embeds this package, mounted on nothing here. Refused alongside the identity provider (rule `IDENTITY`) |
| Documentation (`cmd/auth/docs.go`) | `docs.swagger` — `true`, `false` or `auto`, which is on outside production and off in it — mounts the adapter's `GET <prefix>/openapi.json` and `GET <prefix>/docs`, both unguarded as the reference registers them; `docs.basePath` moves what the document describes and never the mount. Both responses carry a `Content-Security-Policy`, because the reference's Swagger page loads an unpinned CDN bundle onto the auth origin — [docs/config-reference.md](docs/config-reference.md) §12 |
| Rate limiting (`cmd/auth/ratelimit.go`) | net-new to this product — the reference ships no limiter at all. On by default: 10 requests per 60-second window, keyed by account rather than by source address, over the five credential flows, refused with `429 RATE_LIMITED` and a `Retry-After`. The limit is a conditional DynamoDB write every execution environment shares; the in-process tier is a pre-filter in front of it and never the limit, and the whole thing fails open because its counter lives in the same table as the user store — [docs/config-reference.md](docs/config-reference.md) §14 |
| Admin console (`cmd/auth/admin.go`) | the reference's admin console, mounted by the adapter at `admin.basePath` (`/admin`) beside the auth routes and guarded by `admin.accessPolicy` — `is-admin-flag`, `rbac:<role>`, `permission:<perm>`, or `open` for a stack behind a network boundary; `first-user` is refused (RS-17). The five stores behind its tabs follow their `stores.enable` flags; uploads go to S3 (`ui.uploadDir` as `s3://…`) and are served back by the hosted UI under a sandboxing policy; the login is rate limited and does not enforce a second factor; `migrate backfill-users` fills the user directory on a table that predates it. `admin.machineAccess.iam.principals` admits a back-office service on an IAM-signed request — verified by API Gateway on an internal `AWS_IAM` API that CloudFront never routes — to the console's routes with no session, auditing each call as `identity.admin.machine.access` — [docs/config-reference.md](docs/config-reference.md) §16, §16.9 |
| Origin verification (`cmd/auth/origin_verify.go`) | net-new, off by default. With `http.originVerify.secretArn` set, both functions answer a bare `403` — before CORS, the limiters, the access log and every route, preflights and `/healthz` included — to any request without exactly one `X-Origin-Verify` (configurable) value equal to the secret's `AWSCURRENT` or `AWSPREVIOUS` value, compared in constant time; the header is stripped before the routes and kept out of the log. The secret is read at cold start, which refuses to start without a usable one, and again every five minutes, so a rotation needs no redeploy — [docs/config-reference.md](docs/config-reference.md) §19 |
| Infrastructure (`infra/sam`) | HTTP API + Lambda (`provided.al2023`, arm64) + DynamoDB + Secrets Manager, deployed with the plain AWS CLI |
| Observability (`infra/sam`, `cmd/auth/logging.go`) | Nine CloudWatch alarms by default (each optional function adds its own, `docs/cost-model.md` §3.3) — errors, throttles, duration approaching the timeout, concurrency, DynamoDB throttles and consumed capacity both ways, log ingestion — inside CloudWatch's always-free ten, with an SNS target that is a parameter and creates nothing when empty. Log retention is 14 days on an explicit group per function, enforced by `infra/sam/template_test.go` because a group Lambda creates for itself never expires. Structured JSON logs with a deny-list of credential keys and the caller's `X-Correlation-Id` on every line of a request and on every webhook it causes, read from the core's event-context carrier and never parsed twice — [docs/cost-model.md](docs/cost-model.md) |
| Contract suite (`test/contract`) | black-box, parametrised on a base URL, runs against this stack or the reference Express app; a closed or 2FA-required realm is declared, with an account the suite signs in, and its own cases run there ([test/contract/README.md](test/contract/README.md), *Realm modes*) |
| Examples | `examples/angular-client` (ng-awesome-node-auth from npm) and `examples/flutter-client` (awesome_node_auth_flutter from pub.dev), unmodified |

Configuration domains the schema accepts but the binary does not act on yet are **refused at start** (rule `PHASE`), never silently ignored. The list is `unwiredDomains()` in [internal/config/phases.go](internal/config/phases.go). `admin` and `tools` are the latest to leave it: the console is mounted beside the api prefix from the `admin` block ([docs/config-reference.md](docs/config-reference.md) §16); and `tools.enabled` mounts the tools router beside the api prefix behind the posture `tools.auth` has to name (there is no default — RS-16), and hands the core the event bus that bridges its `identity.*` events into the telemetry store and the outgoing webhooks ([docs/config-reference.md](docs/config-reference.md) §17). Each lands with the phase that wires it. `rateLimit` left it in the round before, and was the first whose behaviour has no counterpart upstream at all: the reference ships no limiter, so every default is this product's and an unconfigured deployment is now rate limited. `docs` left it in the round before: `docs.swagger` now decides whether the adapter mounts `GET <prefix>/openapi.json` and `GET <prefix>/docs`, and `auto` — the default — resolves against `deployment.environment`. `runtimeSettings` left it in the round before: the block is the boot-time seed of the settings store, and `runtimeSettings.require2fa` decides what `POST <prefix>/2fa/disable` answers. Six entries left it in the round before: `twoFactor`, `security.jwt.extraClaims` and `security.jwt.claimsWebhook` with the token-claims block; the whole `oauth` domain — `oauth.providers` and `oauth.provisioning`, secret prefix included — with the OAuth block; and `idProvider` and `resourceServer`, secret prefix included, with the identity surface. The whole `email` and `security` domains now load too; `email.siteUrls`, `email.templatesDir` and `email.deliveryWebhook` were the three before them.

## Configuration

Two sources, layered:

1. A JSON document, from `AWESOME_AUTH_CONFIG_FILE=<path>` or inline in `AWESOME_AUTH_CONFIG_JSON`. Neither set means defaults.
2. `AWESOME_AUTH_*` environment variables, one per knob, on top of the document. The SAM template sets only these.

Secrets are never values in the document. A secret-tagged knob is a reference (`{"secretsManager": "<arn>#<jsonKey>"}`, `{"ssmParameter": "<name>"}`, or its environment variable), resolved at cold start in that order; the template passes them as `AWESOME_AUTH_JWT_ACCESS_SECRET_SECRETSMANAGER` and friends. A plaintext secret in the document refuses to start.

What the binary reads, in the order it reads it, plus the `email` and `oauth` domains knob by knob, is in [docs/config-reference.md](docs/config-reference.md). The schema behind it — every default with its reference citation, and the refuse-to-start rules — is in [docs/spec/config-schema.md](docs/spec/config-schema.md).

## Toolchain

Nothing is installed on the host. Every tool runs in a pinned container against the bind-mounted repo:

```bash
./scripts/toolchain.sh go test -race ./...
```

Requires Docker (WSL2 on Windows). Module and build caches live in named volumes, so only source crosses the bind mount.

The DynamoDB store tests run against DynamoDB Local and skip when it is unreachable. To run them, start it on a Docker network and point the container at it by name:

```bash
docker network create awesome-auth-test
docker run -d --name ddblocal --network awesome-auth-test amazon/dynamodb-local -jar DynamoDBLocal.jar -inMemory -sharedDb
DYNAMODB_ENDPOINT=http://ddblocal:8000 TOOLCHAIN_NETWORK=awesome-auth-test ./scripts/toolchain.sh go test -race ./...
```

CI (`.github/workflows/go.yml`) runs the same gate with a DynamoDB Local service container, then builds the Lambda zip and enforces its size budget.

## Deploy

```bash
LAMBDAS="auth webhook-worker script-runner" ./scripts/build-lambda.sh   # one reproducible dist/<name>-lambda.zip per function the template names
./scripts/deploy.sh --profile <profile> --region <region>   # package + deploy with the AWS CLI, no SAM CLI
```

`--profile` and `--region` are required and have no defaults, on purpose. The template, its parameters, the IAM policy (written from the store's exact call list) and the measured cold-start numbers are documented in [infra/sam/README.md](infra/sam/README.md). `scripts/teardown.sh` removes the stack and names what outlives it.

## Verifying a deployment

```bash
AWESOME_AUTH_CONTRACT_BASE_URL=https://<api-id>.execute-api.<region>.amazonaws.com \
AWESOME_AUTH_CONTRACT_REQUIRE=register,csrf,secure-cookies,sessions,totp \
./scripts/toolchain.sh go test -count=1 -v ./test/contract/...
```

`REQUIRE` turns "capability absent" from a skip into a failure, so a deployment that lost a feature cannot pass by skipping it. See [test/contract/README.md](test/contract/README.md).

## Documents

| Document | Purpose |
|---|---|
| [docs/PROGRESS.md](docs/PROGRESS.md) | task board and per-block ledger of the build-out |
| [docs/deviations.md](docs/deviations.md) | index of the three deviation registers (product, store, core), pinned by a test |
| [docs/oidc.md](docs/oidc.md) | the OIDC surface: what identity-provider and resource-server mode serve, how a signing key is rotated, and what v1 deliberately does not do |
| [docs/spec/decisions.md](docs/spec/decisions.md) | decisions the reference does not settle, with reversal cost |
| [docs/spec/wire-contract.md](docs/spec/wire-contract.md) | the HTTP contract extracted from the reference source, which this port is forbidden to break |
| [docs/spec/config-schema.md](docs/spec/config-schema.md) | declarative configuration schema and refuse-to-start rules |
| [docs/spec/data-model.md](docs/spec/data-model.md) | DynamoDB single-table design, access patterns, conditional writes |
| [docs/spec/serverless-gap-analysis.md](docs/spec/serverless-gap-analysis.md) | per-module: survives, adapt, or re-architect under Lambda |
| [docs/spec/parity-gap-node-vs-go.md](docs/spec/parity-gap-node-vs-go.md) | verified capability diff between the reference and awesome-go-auth |
| [docs/spec/reference-issues.md](docs/spec/reference-issues.md) | doc-vs-code disagreements and defects found in the family |
| [docs/spec/recon-manifest.md](docs/spec/recon-manifest.md) | pinned commits and method; every spec claim is reproducible |
| [docs/spec/_extract/](docs/spec/_extract/) | the raw extraction the specs were built from |

## Family

| Repo | Role |
|---|---|
| [awesome-node-auth](https://github.com/nik2208/awesome-node-auth) | Reference implementation and source of truth |
| [awesome-go-auth](https://github.com/nik2208/awesome-go-auth) | Go port; the core this product imports |
| [awesome-rust-auth](https://github.com/nik2208/awesome-rust-auth) | Rust port |
| [awesome-python-auth](https://github.com/nik2208/awesome-python-auth) / [awesome-dart-auth](https://github.com/nik2208/awesome-dart-auth) | Python / Dart ports |
| [ng-awesome-node-auth](https://github.com/nik2208/ng-awesome-node-auth) / [awesome-node-auth-flutter](https://github.com/nik2208/awesome-node-auth-flutter) | Clients that must keep working unmodified |

License: MIT
