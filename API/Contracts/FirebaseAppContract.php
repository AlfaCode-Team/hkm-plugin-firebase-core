<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Project;

/**
 * The one thing a Firebase product plugin asks for.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT IT IS FOR
 * ────────────────────────────────────────────────────────────────────────────
 * Every Firebase product needs the same four things and nothing else: which
 * project this is, a token for its scope, somewhere to sign, and a way to send
 * a request. A plugin that holds those itself holds a copy of the credential
 * chain, the token cache and the error parser — which is how `hkm-plugin-push`
 * and `hkm-plugin-firestore` came to carry two independent implementations of
 * the same OAuth2 exchange, with different expiry margins and different
 * error handling.
 *
 * So a product plugin declares `requires: ["firebase.core"]`, resolves this,
 * and holds no credential code at all.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * HOW A PRODUCT PLUGIN USES IT
 * ────────────────────────────────────────────────────────────────────────────
 * ```php
 * // in a plugin's Provider::register()
 * $container->bindInternal(MyGateway::class, static function ($c) {
 *     $app = $c->make(FirebaseAppContract::class);
 *
 *     return new MyGateway(
 *         transport: $app->transport(),
 *         project:   $app->project(),
 *         scopes:    Scope::set(Scope::RemoteConfig),
 *         baseUrl:   $app->endpoint('firebaseremoteconfig.googleapis.com', EmulatorTarget::…),
 *     );
 * });
 * ```
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT IS RESOLVED PER REQUEST, AND THAT IS DELIBERATE
 * ────────────────────────────────────────────────────────────────────────────
 * The kernel's rule is that a plugin rebinding infrastructure per request binds
 * into the request-scoped `ModuleContainer`, never the `CoreContainer` and never
 * a static — otherwise it leaks across requests under OpenSwoole. A multi-tenant
 * deployment where each tenant has its own Firebase project is exactly that
 * case: {@see self::forProject()} returns a NEW instance rather than mutating
 * this one, so one tenant's project can never be served from another's
 * credential.
 */
interface FirebaseAppContract
{
    /** Which project, and its tenant when one is scoped. */
    public function project(): Project;

    /** Access tokens, per scope set. */
    public function tokens(): GoogleTokenContract;

    /** Signing, locally or through IAM. */
    public function signer(): GoogleSignerContract;

    /** ID token, session cookie and App Check verification. */
    public function verifier(): TokenVerifierContract;

    /** Authenticated, retrying requests. */
    public function transport(): FirebaseTransportContract;

    /**
     * Where a product's requests should go.
     *
     * Returns the emulator's `http://host:port` when that product's emulator
     * variable is set, and `https://<productionHost>` otherwise. A product
     * plugin should build every URL from this rather than from a constant, so
     * that pointing the suite at an emulator needs no code change.
     *
     * @param string          $productionHost e.g. 'firestore.googleapis.com'
     * @param ?EmulatorTarget $emulator       the variable that overrides it, if the
     *                                        product has an emulator at all
     */
    public function endpoint(string $productionHost, ?EmulatorTarget $emulator = null): string;

    /**
     * The emulator host for a product, or null when it is not emulated.
     *
     * A product plugin needs this beyond {@see self::endpoint()} because an
     * emulator changes more than the URL: it takes the bearer token `owner`,
     * speaks plain HTTP, and enforces no security rules.
     */
    public function emulatorHost(EmulatorTarget $target): ?string;

    /** Whether ANY emulator is configured. True means this is not production. */
    public function isEmulated(): bool;

    /**
     * The same core, bound to a different project.
     *
     * For a multi-tenant deployment with one Firebase project per tenant.
     * Returns a new instance; the credential, token cache and signer are
     * rebuilt, so no token minted for one project can be served for another.
     *
     * @param string  $credentials inline service-account JSON, or a path to it
     * @param ?string $projectNumber the numeric project number, for App Check
     */
    public function forProject(string $credentials, ?string $projectNumber = null): self;

    /**
     * The same core, scoped to an Identity Platform tenant.
     *
     * Multi-tenancy *within* one project, as opposed to {@see self::forProject()}.
     * Shares the credential and the token cache, because the project and
     * therefore the scopes are unchanged.
     */
    public function forTenant(?string $tenantId): self;

    /**
     * A one-line description for a status page, holding no secret.
     *
     * Names the project, which credential source won the Application Default
     * Credentials race, whether tokens are shared, and any emulator in play.
     */
    public function describe(): string;
}
