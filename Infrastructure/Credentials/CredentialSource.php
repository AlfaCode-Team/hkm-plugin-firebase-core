<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;

/**
 * One way of proving to Google who this server is.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THERE ARE FIVE OF THESE AND MOST LIBRARIES IMPLEMENT ONE
 * ────────────────────────────────────────────────────────────────────────────
 * A service-account key file is the one everybody implements, because it is
 * what the Firebase console hands you. It is also the one Google's own
 * documentation now advises against for anything running on Google Cloud, since
 * a key file is a long-lived secret that gets committed, copied into CI, and
 * never rotated.
 *
 * The other four exist because real deployments use them:
 *
 *   `service_account`               a key file. Works anywhere, is a standing secret.
 *   `metadata`                      Cloud Run, GCE, GKE, App Engine, Cloud Functions.
 *                                   No secret at all; tokens come from a link-local
 *                                   address. Cannot sign — see GoogleSignerContract.
 *   `authorized_user`               `gcloud auth application-default login`. What a
 *                                   developer's laptop actually has.
 *   `impersonated_service_account`  act as another account. How an operator runs a
 *                                   production task without holding production keys.
 *   `external_account`              Workload Identity Federation: AWS, Azure, any OIDC
 *                                   provider. How this runs on EKS without a Google key.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * MINTING AND SIGNING ARE SEPARATE CAPABILITIES
 * ────────────────────────────────────────────────────────────────────────────
 * Every source can mint an access token. Only `service_account` can sign bytes
 * locally, because only it holds a private key. The rest must go through the
 * IAM Credentials API to sign, which is a network call and a separate IAM grant.
 *
 * {@see self::privateKey()} returning null is how a source says so. It is not a
 * failure — it is the normal state on Cloud Run.
 */
interface CredentialSource
{
    /** The `type` field of an ADC JSON file, or 'metadata'. */
    public function type(): string;

    /**
     * The project id this credential belongs to, or '' when it does not say.
     *
     * A key file carries `project_id`. The metadata server knows it but needs a
     * separate request. An `authorized_user` credential does NOT carry one at
     * all — which is why a developer's laptop needs FIREBASE_PROJECT_ID set
     * even though `gcloud` is logged in, and why that is the single most
     * common local-setup failure.
     */
    public function projectId(): string;

    /**
     * The service account these tokens act as, or '' when unknown.
     *
     * This is the `iss`/`sub` of a custom token and the account IAM checks for
     * a signing grant. An `authorized_user` credential is a *person*, not a
     * service account, and returns ''.
     */
    public function signingEmail(): string;

    /** The PEM private key, or null when this source holds none. */
    public function privateKey(): ?string;

    /** The key id matching {@see self::privateKey()}, or null. */
    public function privateKeyId(): ?string;

    /**
     * An access token for this scope set.
     *
     * Implementations do their own HTTP and do NOT cache: caching is
     * {@see \Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken}'s
     * job, so that one cache serves every source and the expiry margin is
     * decided once.
     *
     * @param list<string> $scopes
     * @param int          $now unix seconds, injected so a test can fix it
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\ApiException
     */
    public function mint(array $scopes, int $now): GrantedToken;

    /**
     * One line naming this source, holding no secret.
     *
     * Appears in `describe()` output and in credential-failure messages, where
     * knowing which of the five won the ADC race is usually the whole answer.
     */
    public function describe(): string;
}
