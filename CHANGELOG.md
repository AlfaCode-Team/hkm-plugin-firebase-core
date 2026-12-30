# Changelog

All notable changes to this plugin are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

First release. The credential, token, signing and verification spine every
Firebase product plugin stands on.

### Added

- **`EmulatorCredential`, the last step of the ADC chain.** The emulators exist
  so a developer can work with no billed project and no key file, and they
  accept `Bearer owner` as full admin — so on exactly that machine the chain
  used to end in a `CredentialException` naming five credential types, none of
  which was the answer. It is reached only when an emulator is configured AND
  nothing else resolved, so a machine holding both a real credential and an
  emulator keeps the real one.

- **The transport picks the token from the URL scheme.** A plain-HTTP URL
  carries the emulator's literal `Bearer owner` and never mints anything;
  `https://` gets a real token. Deciding this per request rather than per app is
  what makes a mixed setup work — emulate Firestore while using real Auth, in
  one process. It is also the safer direction on its own terms: an OAuth access
  token is a bearer credential and has no business on a plaintext connection.
  `MetadataServer` is unaffected, because it goes through `transport()->public()`
  and never asked for a token.

- **`API\FirebaseCore`** — a published factory for surfaces with no module
  container, principally the CLI. `Provider::register()` binds into the
  request-scoped `ModuleContainer` while `CliPipeline::container()` returns the
  CoreContainer, so a consuming plugin's deferred command cannot resolve
  `FirebaseAppContract` at all; read as an absence, that silently removes
  Firebase from the commands an operator runs when something is already wrong.
  `fromEnvironment()` and `forCredential()` build an app without a container,
  and live in `API/` so that no consumer has to import
  `Infrastructure\FirebaseApp` and hard-code the wiring order in `boot()`.

- **Solves `firebase.core`**, publishing five contracts: `FirebaseAppContract`,
  `FirebaseTransportContract`, `GoogleTokenContract`, `GoogleSignerContract` and
  `TokenVerifierContract`. Requires kernel `^1.21.0` and `http.client`, and
  nothing else — zero composer packages at runtime, no SDK, no gRPC.

- **Five credential types, not one.** `service_account`, `metadata` (Cloud Run,
  GCE, GKE, App Engine), `authorized_user` (`gcloud auth
  application-default login`), `impersonated_service_account`, and
  `external_account` (Workload Identity Federation, file and url subject
  sources). The AWS `environment_id` and `executable` sources are refused **by
  name** rather than failing as "no credential" — the latter deliberately and
  permanently, because a credential file that can execute a command is a
  code-execution primitive.

- **Signing without a private key.** On Cloud Run, GKE with Workload Identity,
  App Engine and Cloud Functions there is no key file, so a library that signs
  only locally cannot mint a custom token or a signed Storage URL on any of
  them — everything works until the first `createCustomToken()`. `IamSigner`
  signs through the IAM Credentials API instead, and reports
  `signsLocally(): false` so a caller can decide before signing in a loop.

- **A shared token cache, keyed on the credential AND the sorted scope set.**
  The credential half prevents the cross-tenant leak a scopes-only key would
  create on a shared Redis; the sorted half means two products asking for the
  same scope share one token and one round trip. The key is a hash of the
  credential's type and email — never key material, because a cache key is
  visible to anything that can run `KEYS`.

- **A 300-second expiry margin, applied to both layers.** Google issues tokens
  with `expires_in: 3599`; a token has to survive the round trip it is attached
  to, and under a worker minutes may pass between resolving and sending. A token
  Google issues already inside that margin is refused with the clock named,
  rather than cached and re-minted on every request.

- **Token verification for all three Firebase token types**, each with its own
  key set, issuer and audience, and no way to ask for "whichever" — one
  `verify()` taking an expected issuer is how a session cookie comes to be
  accepted where an ID token was meant, widening the exposure window from one
  hour to fourteen days. `alg` is compared against RS256 rather than obeyed, so
  neither `alg: none` nor `alg: HS256` signed with the public key is accepted.

- **A JWK-to-PEM converter built from hand-assembled ASN.1 DER.** App Check's
  JWKS carries a base64url modulus and exponent and no PEM, and there is no
  openssl function for this; the output is tested byte-for-byte against
  openssl's own export of the same key.

- **Key-set caching driven by the response's own `Cache-Control: max-age`**,
  clamped into [5 min, 24 h] — the floor so a proxy rewriting it to `0` cannot
  turn every verification into a network call, the ceiling because a key is not
  trusted beyond a day whatever a response claims.

- **An error parser for all three of Google's envelopes** — `google.rpc.Status`,
  Identity Toolkit (where the *message* is the machine code), and OAuth2 (a
  plain string where the others have an object). A parser that knows only the
  first reports "unknown error" for every authentication failure.

- **Retries owned by the transport rather than the HTTP client**, so
  `Retry-After` is honoured (capped at 20 s), a POST token exchange is retried
  where the kernel client would not, a non-idempotent write is **not** retried
  unless the caller asks, and a 401 is retried exactly once with a fresh token.

- **An explicit refusal to boot with any emulator variable set in production.**
  An emulator accepts the bearer token `owner`, verifies nothing, and speaks
  plain HTTP to whatever host the variable names — a complete authentication
  bypass aimed at an attacker-chosen host, with nothing about the running system
  looking wrong. An unset `APP_ENV` counts as production.

- **An ADC failure that names every step it tried**, rather than "unable to
  create an API client without credentials" — which is true and does not say
  that `GOOGLE_APPLICATION_CREDENTIALS` pointed at a path that does not exist.

- **An explicit `block_private => false` on the metadata request**, because
  `hkm-plugin-http-client`'s SSRF guard correctly refuses link-local addresses
  and that guard is off by default — so the metadata credential works in a
  default project and breaks in a hardened one. Safe only because the URL is a
  constant in that file.

### Fixed before release

Two defects the test suite found, both of the kind `php -l` and a type checker
cannot see:

- **The metadata server's scope parameter was silently dropped.** `request()`
  accepted a `$query` argument and never applied it, so the server answered with
  a token carrying the instance's default scopes. That does not fail: the
  request two calls later fails `PERMISSION_DENIED` naming a missing scope, which
  reads as an IAM misconfiguration.
- **Service-account emails were percent-encoded into request paths**, turning
  `@` into `%40` where Google's own reference shows the email plain. Replaced
  with a check that refuses a `/` or `:` — which would change which API method
  the path addresses — rather than encoding a character RFC 3986 permits there.

### Not verified

No request from this plugin has ever reached Google. Section "Verified / not
verified" in the README lists exactly what that leaves unproven.
