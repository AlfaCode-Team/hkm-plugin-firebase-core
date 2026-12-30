<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\FirebaseException;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Credentials\ServiceAccountKey;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\CurlClient;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * The one test that talks to Google.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THIS IS WORTH A NETWORK CALL
 * ────────────────────────────────────────────────────────────────────────────
 * Everything else here signs a JWT and verifies it with a library we did not
 * write, which proves the maths and the encoding. It cannot prove that *Google*
 * accepts the assertion: the claim set, the `aud`, the grant type, the form
 * encoding and the scope string are a protocol agreement, and the only party
 * who can confirm it is the other party.
 *
 * `invalid_grant` is the PASS. It means Google accepted the request form,
 * parsed the JWT, verified its structure and looked up the service account —
 * getting all the way to "this account does not exist", which is correct for a
 * key generated in this test. A malformed assertion answers `invalid_request`
 * or `unsupported_grant_type` instead, and those are the failures.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT MOVED HERE FROM hkm-plugin-firestore
 * ────────────────────────────────────────────────────────────────────────────
 * firestore 1.x had its own OAuth2 implementation and this test with it.
 * 2.0.0 deleted that code in favour of this plugin, and `hkm-plugin-push`
 * 2.0.0 did the same. Both of their READMEs cited a live `invalid_grant` as
 * evidence; leaving the test behind in a deleted file would have turned that
 * citation into folklore about code no longer running. It is the same
 * assertion, so it is asserted once, where the assertion now lives.
 *
 * Grouped `network` and excluded from the default run — a suite that goes red
 * when the machine is offline, or when a corporate proxy intercepts TLS, has
 * stopped being a signal about the code. Run it deliberately:
 *
 *     phpunit --group network
 */
#[Group('network')]
final class LiveAssertionTest extends TestCase
{
    #[Test]
    public function google_refuses_a_request_carrying_no_assertion_at_all(): void
    {
        $http = new CurlClient();

        try {
            $probe = $http->request('POST', ServiceAccountKey::TOKEN_URL, [
                'form'    => ['grant_type' => 'urn:ietf:params:oauth:grant-type:jwt-bearer'],
                'timeout' => 10,
            ]);
        } catch (\Throwable $e) {
            self::markTestSkipped("Google's token endpoint is not reachable: " . $e->getMessage());
        }

        self::assertGreaterThanOrEqual(
            400,
            $probe->status(),
            'a grant_type with no assertion must be refused; a 2xx here means something is '
            . 'intercepting the connection and the rest of this test proves nothing',
        );
    }

    #[Test]
    public function google_parses_a_real_assertion_and_answers_invalid_grant(): void
    {
        $http      = new CurlClient();
        $transport = new GoogleTransport($http, timeout: 10);

        $credential = ServiceAccountKey::parse(
            TestKeys::serviceAccountJson('demo', 'svc@demo.iam.gserviceaccount.com'),
            $transport,
        );

        try {
            $credential->mint(Scope::set(Scope::Datastore), time());
            self::fail('a key that belongs to no Google account cannot yield a token');
        } catch (FirebaseException $e) {
            $message = $e->getMessage() . ' ' . json_encode($e->context);

            if (str_contains($message, 'could not be sent') || str_contains($message, 'curl')) {
                self::markTestSkipped('Google is not reachable: ' . $e->getMessage());
            }

            self::assertStringContainsString(
                'invalid_grant',
                $message,
                'Google answered: ' . $message . ' — anything other than invalid_grant means the '
                . 'assertion itself is malformed rather than merely belonging to no account',
            );
        }
    }

    #[Test]
    public function the_invalid_grant_hint_names_the_clock_first(): void
    {
        $http      = new CurlClient();
        $transport = new GoogleTransport($http, timeout: 10);

        $credential = ServiceAccountKey::parse(
            TestKeys::serviceAccountJson('demo', 'svc@demo.iam.gserviceaccount.com'),
            $transport,
        );

        try {
            $credential->mint(Scope::set(Scope::Datastore), time());
            self::fail('expected a refusal');
        } catch (FirebaseException $e) {
            $hint = $e->context['hint'] ?? null;

            if (!\is_string($hint)) {
                self::markTestSkipped('no hint attached — Google answered something else');
            }

            // Against a LIVE invalid_grant, not a fabricated one. The hint is
            // the first thing an operator reads, and a clock a few minutes out
            // produces exactly this error — cheaper to check than a revoked
            // key, so it is named first.
            self::assertStringContainsString('clock', strtolower($hint));
        }
    }
}
