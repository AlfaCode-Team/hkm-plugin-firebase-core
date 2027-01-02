# hkm-plugin-firebase-core

Firebase credentials, access tokens, signing and token verification for the HKM
kernel. **No SDK, no gRPC**: `ext-openssl` to sign, and the kernel's
`HttpClientPort` for everything else.

```json
{ "requires": ["firebase.core"] }
```

This plugin talks to **no Firebase product**. It is the spine every product
plugin stands on — which is why it has no routes, no commands, and nothing on
any pipeline.

---

## Why this exists

Before it, two plugins in this workspace each carried their own copy of the same
OAuth2 exchange:

| | `hkm-plugin-push` | `hkm-plugin-firestore` |
|---|---|---|
| Class | `Infrastructure/Auth/GoogleAccessToken.php` | `Infrastructure/AccessToken.php` + `Jwt.php` + `ServiceAccount.php` |
| Lines | 206 | 524 |
| Scope | `firebase.messaging` | `datastore` |
| Credential types | service-account key only | service-account key only |

Same JWT-bearer flow, written twice, with different expiry margins and different
error handling. A third Firebase product would have made it three. **One token
cache, one credential chain, one error parser** is the whole point.

---

## What it does that `beste/firebase-php` does not

`beste/firebase-php` is the mature, 2,400-star Firebase Admin SDK for PHP, and
it covers far more products than this plugin ever will. On the *core* it
delegates to `google/auth`, and the practical differences are these:

| | this plugin | beste/firebase-php |
|---|---|---|
| Credential types | **5** | 5, via `google/auth` |
| Signing without a private key | **yes** — IAM `signBlob` | **no** — needs a key file |
| Token cache default | shared, via `CachePort` | **in-memory, per process** |
| Scope strategy | **one token per scope set** | per `google/auth` defaults |
| Workload Identity Federation | file + url sources | via `google/auth` |
| `Retry-After` honoured | **yes** | not in the SDK layer |
| Runtime dependencies | **0 packages** | ~20 packages |
| gRPC needed for Firestore | **no** | yes (`google/cloud-firestore`) |
| Products covered | **0** (core only) | 7 |

**The signing one is the deployment surprise.** On Cloud Run, GKE with Workload
Identity, App Engine and Cloud Functions there is no private key — credentials
come from the metadata server, which mints tokens and holds nothing to sign
with. A library that signs only locally cannot mint a **custom token** or a
**signed Storage URL** on any of those runtimes. Everything works until the first
`createCustomToken()`. {@see `Infrastructure/Token/IamSigner.php`}.

---

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `FIREBASE_CREDENTIALS` | — | The service-account JSON **or a path to it**. Both are accepted because both are how it arrives — a mounted file, an env var in a container — and making an operator convert one into the other is a step at which the private key gets mangled |
| `FIREBASE_PROJECT_ID` | from the credential | Required when the credential does not carry one, which a `gcloud` user credential never does |
| `FIREBASE_PROJECT_NUMBER` | — | The **numeric** id. Needed only for App Check, and not derivable from the project id |
| `FIREBASE_TENANT_ID` | — | An Identity Platform tenant |
| `FIREBASE_TIMEOUT` | `15` | Seconds |
| `FIREBASE_CONNECT_TIMEOUT` | `5` | Seconds |
| `GOOGLE_APPLICATION_CREDENTIALS` | — | Google's standard variable, honoured so existing tooling keeps working |

Emulators: `FIRESTORE_EMULATOR_HOST`, `FIREBASE_AUTH_EMULATOR_HOST`,
`FIREBASE_DATABASE_EMULATOR_HOST`, `FIREBASE_STORAGE_EMULATOR_HOST`,
`PUBSUB_EMULATOR_HOST`. **The names are not a pattern** — Firestore's has no
`FIREBASE_` prefix and Pub/Sub's is a Google Cloud variable predating the
Firebase emulator suite. They are a contract with `firebase emulators:start`,
which exports them, so the inconsistency is preserved deliberately.

---

## Wiring it in a project

`firebase-core` is an **essential** module: declare it in `proj.json`
`"essentials"` so it is seeded into every request's graph and every job's.

```jsonc
// proj.json
{
  "essentials": ["firebase.core"]
}
```

Nothing goes in `withPorts([...])`. This plugin publishes module contracts, not
kernel ports, and a `withPorts` closure is an **app-lifetime singleton** — which
for a per-tenant Firebase project would hold one tenant's credential into
another tenant's request.

A project that wants to supply its own implementation — a fake in a test suite,
or a pre-resolved app per tenant — binds `FirebaseAppContract` before this
plugin registers, and the Provider honours it rather than overwriting.

---

## Using it from a product plugin

```php
// module.json
{ "requires": ["firebase.core"] }
```

```php
// Provider::register()
$container->bindInternal(RemoteConfigGateway::class, static function ($c) {
    $app = $c->make(FirebaseAppContract::class);

    return new RemoteConfigGateway(
        transport: $app->transport(),
        project:   $app->project(),
        scopes:    Scope::set(Scope::RemoteConfig),
        baseUrl:   $app->endpoint('firebaseremoteconfig.googleapis.com'),
    );
});
```

Four conveniences are also published for a plugin that needs only one piece —
`FirebaseTransportContract`, `GoogleTokenContract`, `GoogleSignerContract`,
`TokenVerifierContract`. They resolve the same app, so a request holding several
still has **one** credential and **one** token cache.

### On the CLI there is no container to resolve from

`Provider::register()` binds into the request-scoped `ModuleContainer`, which is
where anything holding a credential and a token cache belongs.
`CliPipeline::container()` hands back the **CoreContainer**. Module bindings are
not in it, so a plugin registering a command inside `$cli->defer()` — which is
where any command with constructor dependencies *has* to be built, because
`DeclaredCommands` skips a command whose constructor takes parameters — finds
`has(FirebaseAppContract::class)` simply false, on a perfectly configured
deployment.

Reading that as "Firebase is not installed" is the trap, and it is a quiet one:
it strips Firebase out of exactly the commands an operator runs *because*
something is already broken. `hkm-plugin-push` would have reported "FCM is not
configured" from `push:status` on a working deployment.

So build the app instead of resolving it:

```php
use Plugins\FirebaseCore\API\FirebaseCore;

$cli->defer(static function (CliPipeline $cli): void {
    $core = $cli->container();
    $http = $core->has(HttpClientPort::class) ? $core->make(HttpClientPort::class) : null;

    $firebase = null;

    if ($http instanceof HttpClientPort) {
        try {
            $firebase = FirebaseCore::fromEnvironment($http, $cache);
        } catch (\Throwable) {
            // A credential that cannot be resolved must not take the CLI down:
            // the status command is the one that explains why.
        }
    }

    $cli->command(new SomeCommand($firebase));
});
```

`FirebaseCore::fromEnvironment()` reads the same variables `Provider::register()`
does, so a command and a request see the same project and credential.
`FirebaseCore::forCredential()` is the same thing for a plugin carrying its own
credential — push honours `PUSH_FCM_CREDENTIALS` that way.

Reach for neither inside a request or a job: there the container has the app,
and a second one means a second credential resolution for no gain. Both share
the `CachePort` layer, so the duplication costs a cache read rather than a token
exchange — but on a laptop it still stats the gcloud credential file twice.

**Do not import `Infrastructure\FirebaseApp` to do this yourself.** It is a
module-internal class; the factory is in `API/` precisely so that the wiring
order in `boot()` can change without breaking every plugin that copied it.

---

## The Application Default Credentials chain

```
1. FIREBASE_CREDENTIALS              inline JSON or a path
2. GOOGLE_APPLICATION_CREDENTIALS    a path
3. ~/.config/gcloud/application_default_credentials.json
4. the Google Cloud metadata server
```

Steps 3 and 4 are in that order **on purpose, and it is the opposite of what
looks right**. The metadata server is more "production", so putting it first
seems safer. But a developer who has run `gcloud auth application-default login`
*and* is working inside Cloud Shell or a GCE dev box has both, and silently
preferring the instance identity over the one they explicitly logged in with
uses permissions they never checked.

Steps 1 and 2 do **not** fall through on a malformed credential. Falling past an
explicitly-set credential is how a deployment ends up silently running on a
developer's laptop identity.

**A failure names every step that was tried.** `beste/firebase-php` fails this
case with "Unable to create an API client without credentials", which is true and
is the least useful possible message — it does not say that
`GOOGLE_APPLICATION_CREDENTIALS` was set and pointed at a path that does not
exist, which is the actual cause most of the time.

---

## The SSRF guard blocks the metadata server, and that guard is correct

`hkm-plugin-http-client`'s `OutboundTarget` refuses link-local addresses, naming
`169.254.169.254` specifically, because "fetch this URL" reaching the metadata
service is the canonical SSRF escalation — it hands out IAM tokens to anyone who
can make the server issue a GET.

That guard is **off by default** (`HTTP_CLIENT_BLOCK_PRIVATE`), so the metadata
credential works in a default project and breaks in a hardened one. Since the
hardened setting is the right one, the metadata request opts out **explicitly**
with `block_private => false`.

That opt-out is safe here and nowhere else: the URL is a constant in
`MetadataServer.php`, not built from a request, a config value, or anything a
user can influence. **A plugin that passes `block_private => false` for a URL it
did not hard-code has reintroduced the vulnerability the guard exists for.**

`metadata.google.internal` is preferred over the bare IP, because on GKE the
name resolves through cluster DNS to the node's metadata proxy, which applies
Workload Identity. Hitting `169.254.169.254` directly gets the **node's** service
account — a different, usually more privileged identity, and nothing in the
response says so.

---

## Emulators are refused in production

An emulator accepts the literal bearer token `owner`, verifies nothing, and
speaks plain HTTP to whatever host its variable names. One of those variables
surviving into a production deployment is a **complete authentication bypass
pointed at an attacker-chosen host** — and nothing about the running system looks
wrong, because the emulator answers happily.

So boot **fails** when `APP_ENV` is production and any emulator variable is set.
An unset `APP_ENV` is treated as production, which is the safe direction.

### `FIREBASE_AUTH_EMULATOR_HOST` does not make emulator sign-in work

The variable is honoured by `endpoint()`, by `describe()` and by the guard
above, and **Firebase sign-in still cannot be exercised against the Auth
emulator**. The emulator mints tokens with `alg: none` and an empty signature;
`FirebaseTokenVerifier` refuses unsigned tokens in every configuration, because
an "accept unsigned when emulated" branch is one stray variable away from
accepting forged tokens in production. So `hkm-plugin-auth`'s
`FirebaseAuthLayer` rejects every token the emulator issues, and no flag here
will change that.

A project that needs the path anyway has to bind its own
`TokenVerifierContract` — `Provider::register()` honours an existing binding
precisely so a harness can — and it owns whatever it then accepts.

Emulated Firestore, Realtime Database and Storage are unaffected.
`firebase:status` warns when this variable is set.

The token verifier also refuses `alg: none`, which is what the Auth emulator
mints, **in every configuration**. An "accept unsigned tokens when emulated"
branch is one stray environment variable away from accepting forged tokens in
production.

### Below production, the emulators work with no credential at all

That is the point of them, and it needs two things that are easy to get wrong.

**A credential that is the absence of one.** `EmulatorCredential` is the LAST
step of the ADC chain. Without it, a laptop with `FIRESTORE_EMULATOR_HOST` set,
no key file and no `gcloud login` — exactly the setup the emulators exist for —
ended in a `CredentialException` listing five credential types, none of which
was the answer. It still needs `FIREBASE_PROJECT_ID`, because an emulator builds
paths from a project id; any value does, and `demo-` prefixed ids are the one
case the emulators guarantee can never reach a real project.

It is last, not first, so a machine holding **both** a real credential and an
emulator keeps the real one.

**A token chosen per request, not per app.** `transport()->send()` decides from
the URL **scheme**: plain HTTP gets `Bearer owner` and mints nothing, `https://`
gets a real token.

```
FIRESTORE_EMULATOR_HOST=127.0.0.1:8080     # Firestore emulated
FIREBASE_CREDENTIALS=...                   # Auth for real

$app->endpoint('firestore.googleapis.com',      EmulatorTarget::Firestore)
    → http://127.0.0.1:8080                     → Bearer owner
$app->endpoint('identitytoolkit.googleapis.com', EmulatorTarget::Auth)
    → https://identitytoolkit.googleapis.com     → Bearer ya29.…
```

A flag on the app could only be all-or-nothing, and mixed setups are ordinary.
Scheme is also the safer rule on its own terms: an OAuth access token is a bearer
credential and has no business travelling over plaintext. `MetadataServer` is
unaffected — it goes through `transport()->public()` and never asked for a token.

**So a product plugin needs no emulator branch**, and cannot get it wrong.
Build URLs with `endpoint()` and the decision is already made.

---

## Minting: custom tokens and session cookies

`AuthTokenContract` is the other direction from verification — producing a
credential for a user rather than checking one someone handed you.

```php
public function __construct(private AuthTokenContract $tokens) {}

// Signed locally with the private key, or through IAM signBlob on a keyless
// runtime. Developer claims go in NESTED, which is what Firebase reads.
$custom = $this->tokens->createCustomToken('user-123', ['role' => 'editor']);

// A network call, not a signature: Google mints this one, from an ID token
// that must come from a recent sign-in (about five minutes).
$cookie = $this->tokens->createSessionCookie($idToken, ttl: 86400);
```

**Developer claims are nested under `claims`.** Pass them to
`createCustomToken()` and they land in the right place. Written at the top
level of a hand-assembled token they are dropped in silence, and the symptom is
a security rule that never matches.

**Claims are visible to the client.** They are a channel for authorization
facts the client may read, never for secrets.

**Neither method is authorization.** Deciding that a request may mint a
credential for user X is the calling module's job, in its service layer,
against the store that owns memberships. A controller that passes a user id
from request input into `createCustomToken()` has written an account-takeover
endpoint, and nothing here can tell.

Refused up front rather than at exchange: reserved claim names, a uid over 128
**bytes**, a custom-token TTL outside 1–3600 seconds, and a cookie TTL outside
Google's 5-minutes-to-14-days window.

Note that `createSessionCookie()` against the **Auth emulator** returns a cookie
this plugin's verifier will refuse — see the emulator section above. The round
trip is the only part of that path that works.

## Token verification: three types, not interchangeable

| | keys | `iss` | `aud` |
|---|---|---|---|
| ID token | `securetoken@system` x509 | `https://securetoken.google.com/<projectId>` | `<projectId>` |
| Session cookie | identitytoolkit `publicKeys` | `https://session.firebase.google.com/<projectId>` | `<projectId>` |
| App Check | appcheck JWKS | `https://firebaseappcheck.googleapis.com/<projectNUMBER>` | contains `projects/<projectNUMBER>` |

Each is its own method with its own key set and expected issuer, and there is no
way to ask for "whichever". One `verify()` taking an expected issuer is how a
**session cookie comes to be accepted where an ID token was meant** — and an ID
token lasts an hour where a cookie lasts up to 14 days, so that widens the
exposure window 336×.

`alg` is **compared** against RS256, never obeyed. A verifier that honours the
token's own `alg` can be handed `alg: none`, or handed `alg: HS256` and tricked
into using the RSA *public* key — which is public — as an HMAC secret. Both
forge any claim set, and both are tested.

**What verification does not tell you**: that the user still exists, is enabled,
or has not been signed out everywhere. All three need the user record. A
Firebase ID token stays verifiable for its full hour regardless.
`VerifiedToken::wasRevokedBy()` is the comparison, once the Auth plugin has done
that lookup.

### Two key formats, and one of them has no PEM

ID tokens and session cookies verify against **x509 certificates** — the public
key has to be extracted, because `openssl_verify` will not take a certificate.
App Check verifies against a **JWKS**, which is a base64url modulus and exponent
and no PEM anywhere; turning that into something openssl accepts means building
the ASN.1 DER by hand. Writing one parser for all three yields an empty key set
for App Check, which then makes every App Check token fail as *unknown kid*
rather than as *we cannot read the key set*.

The hand-built DER is tested byte-for-byte against openssl's own export of the
same key.

### The key-set cache lifetime comes from Google

These rotate roughly daily and the response says how long it is good for in
`Cache-Control: max-age`. A fixed TTL is wrong in both directions. `max-age` is
parsed and clamped into **[5 min, 24 h]** — the floor so a proxy rewriting it to
`0` cannot turn every verification into a network call, the ceiling because a key
is not trusted for longer than a day whatever a response claims.

---

## The expiry margin

Google issues access tokens with `expires_in: 3599`. A cache that stores one for
3599 seconds and a caller that checks `now < expiry` will both be right and the
request will still fail — the token has to survive the round trip it is attached
to, and under a worker several minutes may pass between resolving it and sending.

So a token is spent **300 seconds before** Google stops accepting it. The cost of
being wrong in this direction is one extra exchange an hour. The cost of being
wrong in the other is an intermittent 401 under load, on a request that had no
reason to fail.

A token Google issues **already inside** that margin is refused rather than
cached, naming the clock: the only plausible cause is NTP, and caching it would
make every request mint a new one.

---

## The cache key, and why a tenant cannot read another's token

Derived from the credential's identity **and** the sorted scope set. Both halves
are load-bearing:

- **The credential.** A deployment with one Firebase project per tenant runs
  several of these in one process against one shared Redis. A key derived from
  scopes alone would serve tenant A's token to tenant B — the exact cross-tenant
  leak the kernel's container rules prevent, reintroduced through the cache.
- **The sorted scope set.** Two products asking for the same scope share one
  token; the same scopes in a different order must not mint twice.

The credential half is a hash of the type and signing email, **never key
material** — a cache key on a shared Redis is visible to anything that can run
`KEYS`. A key file and a metadata credential for the same account are
deliberately indistinguishable: they mint equivalent tokens, so sharing is
correct and halves the exchanges.

`forProject()` returns a **new instance** rather than mutating, so no token
minted for one project can be served for another under an OpenSwoole worker.

---

## Scopes: never `cloud-platform`

The convenient thing is to mint one `cloud-platform` token and use it for
everything. It works, and it is wrong: that scope is *view and manage your data
across Google Cloud Platform services* — every bucket, every database, Compute
Engine. A document store that is compromised should not be able to delete a VM.

So a token is minted per scope, named once in `Domain/ValueObjects/Scope.php`.
`cloud-platform` is used for exactly one thing: the IAM Credentials API, which
accepts nothing narrower.

Two traps recorded there:

- **Realtime Database needs `userinfo.email` alongside `firebase.database`.** A
  token without it is accepted by the token endpoint and then refused by the
  database.
- **A Compute Engine instance is created with a restricted scope set**, and a
  metadata token is silently narrowed to it no matter what this code asks for. A
  Firestore call then fails `PERMISSION_DENIED` with a correct-looking IAM
  configuration.

---

## Three error envelopes, not one

```
1. google.rpc.Status   {"error":{"code":400,"message":"…","status":"INVALID_ARGUMENT"}}
                       Firestore, FCM v1, App Check
2. Identity Toolkit    {"error":{"code":400,"message":"EMAIL_NOT_FOUND","errors":[…]}}
                       Firebase Auth — the MESSAGE is the machine code
3. OAuth2              {"error":"invalid_grant","error_description":"…"}
                       the token endpoints — a plain STRING where the others have an object
```

A parser that knows only the first reports "unknown error" for two thirds of real
failures, including **every** authentication failure. A body matching none of the
three is kept verbatim and truncated, because an HTML page from a proxy is itself
the diagnosis.

---

## Retries belong to the transport, not the HTTP client

`hkm-plugin-http-client` retries 5xx and 429 itself, on a fixed schedule, for
idempotent verbs only. Both are wrong here, so `retry => 0` is passed on every
call and the backoff lives in `GoogleTransport`:

- **`Retry-After` is honoured.** Backing off on a fixed schedule retries before
  the window opens, which extends the ban rather than waiting it out. Capped at
  20 s, so a proxy answering `Retry-After: 86400` cannot park a worker for a day.
- **A token exchange is a POST** and so is never auto-retried by the client, yet
  it is the most retryable request in the system — it has no side effect at all.
- **A non-idempotent write is not retried.** A `:commit` that timed out may have
  been applied; retrying duplicates the write and the caller never learns. So
  retries are **opt-in per call** and default to zero.
- **A 401 is retried exactly once**, with a fresh token. More than once turns a
  revoked key into a tight loop against `oauth2.googleapis.com`.

---

## Shapes that differ between endpoints, and bite

| | OAuth2 token endpoint | metadata server | IAM `generateAccessToken` |
|---|---|---|---|
| scope parameter | `scope`, **space**-delimited | `scopes`, **comma**-delimited | `scope`, a **list** |
| response token | `access_token` | `access_token` | **`accessToken`** |
| response expiry | `expires_in` (relative) | `expires_in` (relative) | **`expireTime`** (RFC 3339 absolute) |

A reader written for one silently produces a token that is empty, or one that
expired in 1970. `signBlob` adds a fourth: its `signedBlob` is **standard
base64**, not base64url — decoding it as base64url succeeds on most inputs and
corrupts the ones containing `+` or `/`, producing a signature that fails
verification perhaps one time in four. All four are tested.

---

## `firebase:status`

The ADC chain has six steps and every failure here looks the same from outside:
a 401 or a 403 from a Google API, hours after a deploy. The command prints the
identity, the signing mode and the full credential trace — which step won, and
why each earlier one declined — and then **mints a real access token**.

That last part is the point. Resolving a credential proves a file parsed. It
proves nothing about a revoked key, a deleted service account, or a clock too
far out for the JWT-bearer exchange, and each of those is silent until
production.

```
hkm firebase:status             # resolve, describe, and exchange
hkm firebase:status --offline   # resolve and describe only
```

Under an emulator the exchange is reported as **skipped**, not faked: an
emulator takes the literal token `owner` and verifies nothing, so there is
nothing the step could prove. No secret is printed — the signing email is an
identity, not a credential.

## Testing

```sh
HKM_KERNEL_PATH=/path/to/hkm-kernel vendor/bin/phpunit
```

The suite drives every credential type through a scripted `HttpClientPort` and
asserts the **exact request** built against each endpoint's published contract.
The cryptography is not stubbed: tests sign with a genuine 2048-bit RSA key and
verify with `openssl_verify` — the other half of the library, not this plugin's
code — and a tampered claim set is confirmed to fail it.

`tests/BootTest.php` runs the plugin through the **real boot pipeline**, because
everything `module.json` declares is validated by the boot compiler and none of
it is visible to `php -l` or a type checker.

---

## Verified / not verified

**Verified**: 207 tests, 467 assertions, green on PHP 8.6.1, plus 3 live
network tests run separately. A custom token is checked **end to end**: minted
through the real signer, then its RS256 signature verified with `openssl`
against the matching public key and its claims decoded — so those are
assertions about a JWT that cryptographically verifies, not about a string this
plugin assembled. Verification is done with `openssl` rather than this plugin's
own decoder, because a verifier sharing code with the minter can agree with it
about something they are both wrong about. `firebase:status` is executed for real in
`StatusCommandTest` — through `AbstractCommand::execute()` with a `BufferIO`,
including the revoked-key path, where the resolve succeeds and the exchange is
what fails. The hand-built
JWK→PEM DER is byte-identical to openssl's own export of the same key, and a key
rebuilt from a JWK verifies what the matching private key signed. Both JWT
forgery classes (`alg: none`, `alg: HS256` with the public key as the HMAC
secret) are confirmed refused. The plugin boots through the real kernel boot
pipeline. Two defects were found and fixed by these tests before release: the
metadata server's scope parameter was being **silently dropped** (producing a
default-scoped token and a `PERMISSION_DENIED` two calls later), and
service-account emails were percent-encoded into request paths where Google's
reference shows them plain.

**A real request HAS reached Google's token endpoint**, and this is the one
claim here backed by the other party. `phpunit --group network` signs an
assertion with a throwaway key and sends it to `oauth2.googleapis.com`; Google
answers `invalid_grant — account not found`, which is the pass. It means Google
accepted the request form, parsed the JWT, verified its structure and looked the
account up — getting all the way to "this account does not exist", which is
correct for a key generated in the test. A malformed assertion answers
`invalid_request` or `unsupported_grant_type` instead. So the claim set, the
`aud`, the grant type, the form encoding and the scope string are confirmed
accepted, and the `invalid_grant` hint is confirmed against a live one rather
than a fabricated body.

Those tests are excluded from the default run: a suite that goes red when the
machine is offline, or when a proxy intercepts TLS, has stopped being a signal
about the code.

**Not verified — read this before trusting it in production:**

- **No token has ever been successfully minted.** The live test above proves
  Google accepts the *shape* of the assertion; it does not prove a real key
  yields a real token, because no real key has been used. Nothing has been
  impersonated or federated, and nothing has been signed through `signBlob`.
- **The scope strings** in `Scope.php` reach Google only in the live test, which
  expects a refusal — so the endpoint parsed the scope parameter but never acted
  on it. A wrong scope fails closed, with a 403 naming it, but at first real use.
- **The emulator path has never run against an actual emulator.** `BootTest`,
  `EmulatorTest` and firestore's suite all exercise it against a fake that
  answers as one. The emulators need a Java runtime, which is not installed
  here. So the `Bearer owner` rule and `EmulatorCredential` are reasoned from
  the emulators' documented behaviour, not observed.
- **The App Check replay-protection endpoint** is a `v1beta` path and has never
  been called. Google may move it.
- **Resolving these contracts from a consuming plugin** — a module declaring
  `requires: ["firebase.core"]` and calling `make(FirebaseAppContract::class)` —
  is not covered. The boot test proves the manifest compiles; it does not drive a
  request through `materialize()`, so the scope-isolation seam is unexercised.
- **`ImpersonatedServiceAccount`, `ExternalAccount` and `MetadataServer`** have
  each only ever answered a scripted client. The metadata path in particular has
  never run on a Google Cloud runtime.
- **Nothing about quotas, 429s under real load, or the IAM `signBlob` rate
  limit** has been exercised.

To exercise the token path for real, point `FIREBASE_CREDENTIALS` at a key for a
throwaway project and call `tokens()->token(Scope::set(Scope::Datastore))`. That
is one round trip and costs nothing.
