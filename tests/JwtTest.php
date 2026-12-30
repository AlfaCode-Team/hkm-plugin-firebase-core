<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Signing and encoding, checked against openssl rather than against itself.
 */
final class JwtTest extends TestCase
{
    #[Test]
    public function a_signed_token_verifies_with_openssl(): void
    {
        $keys = TestKeys::rsa();

        $token = Jwt::rs256(['sub' => 'user-1', 'iat' => 1_700_000_000], $keys['private'], 'key-1');

        [$header, $payload, $signature] = explode('.', $token);

        // openssl_verify is the OTHER half of the library, not this plugin's
        // code. A test that verified with this plugin's own verifier would pass
        // even if both halves were wrong in the same way.
        self::assertSame(
            1,
            openssl_verify(
                $header . '.' . $payload,
                Jwt::decode($signature),
                $keys['public'],
                OPENSSL_ALGO_SHA256,
            ),
        );
    }

    #[Test]
    public function a_tampered_claim_set_fails_verification(): void
    {
        $keys = TestKeys::rsa();

        $token = Jwt::rs256(['sub' => 'user-1'], $keys['private']);

        [$header, $payload, $signature] = explode('.', $token);

        // Swap the subject and keep the signature: this is the forgery the
        // signature exists to catch, and asserting it fails is the only way to
        // know the signature covers the payload at all.
        $forged = Jwt::encode((string) json_encode(['sub' => 'admin']));

        self::assertSame(
            0,
            openssl_verify(
                $header . '.' . $forged,
                Jwt::decode($signature),
                $keys['public'],
                OPENSSL_ALGO_SHA256,
            ),
        );
    }

    #[Test]
    public function base64url_uses_the_url_safe_alphabet_and_no_padding(): void
    {
        // These bytes base64 to "+/+/", which is the whole point: plain base64
        // here produces a token Google refuses as invalid_request, and only for
        // the payloads whose encoding happens to contain + or /.
        $encoded = Jwt::encode("\xfb\xff\xbf\xbf\xef");

        self::assertStringNotContainsString('+', $encoded);
        self::assertStringNotContainsString('/', $encoded);
        self::assertStringNotContainsString('=', $encoded);
        self::assertSame("\xfb\xff\xbf\xbf\xef", Jwt::decode($encoded));
    }

    #[Test]
    public function decoding_refuses_a_segment_that_is_not_base64url(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/not valid base64url/');

        // base64_decode in lenient mode accepts this and returns bytes decoded
        // from whatever it could use. Strict mode refuses, which is correct: a
        // malformed segment is a malformed token, not one to guess at.
        Jwt::decode('not valid base64!!! @@@', 'token payload');
    }

    #[Test]
    public function kid_is_omitted_from_the_header_when_it_is_not_known(): void
    {
        $keys = TestKeys::rsa();

        $header = json_decode(
            Jwt::decode(explode('.', Jwt::rs256(['a' => 1], $keys['private']))[0]),
            true,
        );

        // Absent, not null. `"kid": null` is not the same as no member, and
        // Google's parsers read the former as a malformed key hint.
        self::assertArrayNotHasKey('kid', $header);
        self::assertSame(['alg' => 'RS256', 'typ' => 'JWT'], $header);
    }

    #[Test]
    public function kid_is_present_when_it_is_known(): void
    {
        $keys = TestKeys::rsa();

        $header = json_decode(
            Jwt::decode(explode('.', Jwt::rs256(['a' => 1], $keys['private'], 'abc123'))[0]),
            true,
        );

        self::assertSame('abc123', $header['kid']);
    }

    #[Test]
    public function slashes_in_a_claim_are_not_escaped(): void
    {
        $keys = TestKeys::rsa();

        $token = Jwt::rs256(
            ['aud' => 'https://oauth2.googleapis.com/token'],
            $keys['private'],
        );

        $payload = Jwt::decode(explode('.', $token)[1]);

        // Without JSON_UNESCAPED_SLASHES this is `https:\/\/…`. Both are valid
        // JSON and Google accepts both, but the bytes differ, so two tokens for
        // identical claims would differ — and a fixture comparison would fail
        // for a reason that has nothing to do with the token being wrong.
        self::assertStringContainsString('https://oauth2.googleapis.com/token', $payload);
        self::assertStringNotContainsString('\\/', $payload);
    }

    #[Test]
    public function a_mangled_private_key_is_refused_by_name(): void
    {
        $this->expectException(TokenException::class);
        // The message must name newlines: openssl's own error does not, and
        // that omission is what costs an hour.
        $this->expectExceptionMessageMatches('/newlines/');

        Jwt::rs256(['a' => 1], TestKeys::manglePem(TestKeys::rsa()['private']));
    }

    #[Test]
    public function the_signing_input_is_the_same_bytes_both_signers_sign(): void
    {
        $claims = ['sub' => 'x', 'iat' => 1];

        $local = explode('.', Jwt::rs256($claims, TestKeys::rsa()['private'], 'k'));

        // IamSigner assembles the token from signingInput() and appends a
        // signature it did not compute. If the two assemblies ever differ, the
        // IAM path produces tokens whose signature covers different bytes than
        // the ones sent — valid-looking and unverifiable.
        self::assertSame(
            $local[0] . '.' . $local[1],
            Jwt::signingInput($claims, 'k'),
        );
    }
}
