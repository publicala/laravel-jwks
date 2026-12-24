<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Builder;
use Publicala\Jwks\InvalidTokenReason;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\Verifier;

function signedFixture(string $pem, string $kid, array $overrides = []): string
{
    $encoder = new JoseEncoder;
    $header = $encoder->base64UrlEncode($encoder->jsonEncode(['kid' => $kid, 'alg' => 'ES256', 'typ' => 'report+jwt']));
    $claims = $overrides + ['iss' => 'primary', 'aud' => 'analytics', 'iat' => time() - 1, 'exp' => time() + 60, 'jti' => 'example'];
    $payload = $header.'.'.$encoder->base64UrlEncode($encoder->jsonEncode(array_filter($claims, fn ($value) => $value !== null)));

    return $payload.'.'.$encoder->base64UrlEncode((new Sha256)->sign($payload, InMemory::plainText($pem)));
}

it('accepts fractional dates and optional nbf from an existing issuer', function () {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $now = new DateTimeImmutable('-1 second');
    $token = (new Builder(new JoseEncoder, ChainedFormatter::default()))
        ->withHeader('kid', $issuer->jwks()['keys'][0]['kid'])
        ->identifiedBy('example')
        ->issuedBy('primary')->permittedFor('analytics')->issuedAt($now)
        ->expiresAt($now->modify('+120 seconds'))
        ->getToken(new Sha256, InMemory::plainText($pem));

    $verifier = new Verifier('primary', 'analytics', KEY_URL, 120, 'JWT');
    expect($verifier->verify($token->toString())['iss'])->toBe('primary');
});

it('checks the signature even when the key ID is recognized', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    publishKeys($issuer);
    expect(refusal(signedFixture(keyPair()[0], $issuer->jwks()['keys'][0]['kid'])))->toBe(InvalidTokenReason::InvalidSignature);
});

it('says which identity or lifetime rule a token breaks', function (array $overrides, InvalidTokenReason $reason) {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $token = signedFixture($pem, $issuer->jwks()['keys'][0]['kid'], $overrides);
    expect(refusal($token, new Verifier('primary', 'analytics', KEY_URL, 120, 'report+jwt')))->toBe($reason);
})->with([
    'wrong issuer' => [['iss' => 'other'], InvalidTokenReason::UnexpectedIssuer],
    'wrong audience' => [['aud' => 'reporting'], InvalidTokenReason::UnexpectedAudience],
    'multiple audiences' => [['aud' => ['analytics', 'reporting']], InvalidTokenReason::UnexpectedAudience],
    'audience object' => [['aud' => (object) ['analytics']], InvalidTokenReason::UnexpectedAudience],
    'missing expiry' => [['exp' => null], InvalidTokenReason::InvalidDate],
    'missing issue time' => [['iat' => null], InvalidTokenReason::InvalidDate],
    'missing ID' => [['jti' => null], InvalidTokenReason::MissingTokenId],
    'numeric string' => [['iat' => (string) time()], InvalidTokenReason::InvalidDate],
    'invalid date type' => [['iat' => []], InvalidTokenReason::Malformed],
    'empty subject' => [['sub' => ' '], InvalidTokenReason::InvalidSubject],
    'blank ID' => [['jti' => ' '], InvalidTokenReason::MissingTokenId],
    'invalid ID type' => [['jti' => true], InvalidTokenReason::MissingTokenId],
    'expired' => [['iat' => time() - 60, 'exp' => time() - 10], InvalidTokenReason::Expired],
    'too long' => [['exp' => time() + 86400], InvalidTokenReason::InvalidLifetime],
    'too long and expired' => [['iat' => time() - 7200, 'exp' => time() - 60], InvalidTokenReason::InvalidLifetime],
    'expired before a future issuance' => [['iat' => time() + 30, 'exp' => time() - 10], InvalidTokenReason::InvalidLifetime],
    'future issuance with nbf' => [['iat' => time() + 30, 'nbf' => time() - 30], InvalidTokenReason::NotYetValid],
    'not active' => [['nbf' => time() + 30], InvalidTokenReason::NotYetValid],
]);

it('applies clock tolerance and subject requirements per verifier', function () {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $token = signedFixture($pem, $issuer->jwks()['keys'][0]['kid'], ['iat' => time() + 10]);
    $tolerant = new Verifier('primary', 'analytics', KEY_URL, 120, 'report+jwt', leewaySeconds: 30);
    $strict = new Verifier('primary', 'analytics', KEY_URL, 120, 'report+jwt', leewaySeconds: 30, requireSubject: true);
    expect($tolerant->verify($token))->toHaveKey('jti')
        ->and(refusal($token))->toBe(InvalidTokenReason::NotYetValid)
        ->and(refusal($token, $strict))->toBe(InvalidTokenReason::InvalidSubject);
});

it('refuses a token that expires before it becomes active, whatever the tolerance', function () {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $token = signedFixture($pem, $issuer->jwks()['keys'][0]['kid'], ['nbf' => time() + 20, 'exp' => time() + 10]);
    $tolerant = new Verifier('primary', 'analytics', KEY_URL, 120, 'report+jwt', leewaySeconds: 30);
    expect(refusal($token, $tolerant))->toBe(InvalidTokenReason::InvalidLifetime);
});

it('refuses a verified token from the instant it expires', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    publishKeys($issuer);
    $this->travelTo(now()->startOfSecond());
    $token = $issuer->sign('analytics', 60, 'report+jwt');

    $this->travel(59)->seconds();
    expect(verifier()->verify($token))->toHaveKey('jti');
    $this->travel(1)->seconds();
    expect(refusal($token))->toBe(InvalidTokenReason::Expired);
});

it('applies the clock tolerance to the expiry', function () {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $token = signedFixture($pem, $issuer->jwks()['keys'][0]['kid'], ['iat' => time() - 60, 'exp' => time() - 20]);
    $verifier = fn (int $leewaySeconds): Verifier => new Verifier('primary', 'analytics', KEY_URL, 120, 'report+jwt', leewaySeconds: $leewaySeconds);
    expect($verifier(30)->verify($token))->toHaveKey('jti')
        ->and(refusal($token, $verifier(10)))->toBe(InvalidTokenReason::Expired);
});

it('returns nested claims as objects', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    publishKeys($issuer);
    $token = $issuer->sign('analytics', 60, 'report+jwt', claims: ['account' => ['id' => 7], 'tags' => ['a', 'b']]);
    expect(verifier()->verify($token))->account->toEqual((object) ['id' => 7])->tags->toBe(['a', 'b']);
});

it('pins the type and refuses malformed tokens before fetching keys', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $typed = $issuer->sign('analytics', 60, 'example+jwt');
    expect(refusal('broken'))->toBe(InvalidTokenReason::Malformed)
        ->and(refusal($typed))->toBe(InvalidTokenReason::UnexpectedHeader);
    Http::assertNothingSent();
    publishKeys($issuer);
    expect((new Verifier('primary', 'analytics', KEY_URL, 120, 'example+jwt'))->verify($typed))->toHaveKey('jti');
});

it('requires an explicit type and a fixed header profile before fetching keys', function (array $header) {
    $encoder = new JoseEncoder;
    $encoded = $encoder->base64UrlEncode($encoder->jsonEncode($header + ['kid' => 'key', 'alg' => 'ES256']));
    $token = $encoded.'.e30.'.$encoder->base64UrlEncode(str_repeat('a', 64));
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 120, 'JWT');
    expect(refusal($token, $verifier))->toBe(InvalidTokenReason::UnexpectedHeader);
    Http::assertNothingSent();
})->with([
    'no explicit type' => [[]],
    'other algorithm' => [['typ' => 'JWT', 'alg' => 'RS256']],
    'extra field' => [['typ' => 'JWT', 'jku' => 'https://other.example/keys']],
    'no key ID' => [['typ' => 'JWT', 'kid' => '']],
    'invalid key ID type' => [['typ' => 'JWT', 'kid' => 7]],
    'long key ID' => [['typ' => 'JWT', 'kid' => str_repeat('a', 129)]],
]);

it('refuses oversized tokens and short signatures before fetching keys', function (int $claimBytes, int $signatureBytes) {
    $encoder = new JoseEncoder;
    $header = $encoder->base64UrlEncode($encoder->jsonEncode(['kid' => 'key', 'alg' => 'ES256', 'typ' => 'report+jwt']));
    $claims = $encoder->base64UrlEncode($encoder->jsonEncode(['data' => str_repeat('a', $claimBytes)]));
    $token = $header.'.'.$claims.'.'.$encoder->base64UrlEncode(str_repeat('a', $signatureBytes));
    expect(refusal($token))->toBe(InvalidTokenReason::Malformed);
    Http::assertNothingSent();
})->with(['oversized' => [16384, 64], 'short signature' => [1, 63]]);

it('refuses a payload it cannot read as malformed before fetching keys', function (string $payload) {
    [$header, , $signature] = explode('.', signedFixture(keyPair()[0], 'key'));
    expect(refusal($header.'.'.(new JoseEncoder)->base64UrlEncode($payload).'.'.$signature))->toBe(InvalidTokenReason::Malformed);
    Http::assertNothingSent();
})->with(['not JSON' => ['claims'], 'a name no object can hold' => ['{"\u0000name": 1}']]);

it('requires trusted configuration', function () {
    expect(fn () => verifier('http://issuer.example/keys'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => verifier('https://user:secret@issuer.example/keys'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => verifier('https://issuer example/keys'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier(' ', 'analytics', KEY_URL, 120, 'JWT'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', ' ', KEY_URL, 120, 'JWT'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 120, ' '))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 0, 'JWT'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 120, 'JWT', cacheSeconds: 0))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 86401, 'JWT'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 120, 'JWT', leewaySeconds: 61))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 120, 'JWT', outageMaxAgeSeconds: -1))->toThrow(InvalidArgumentException::class);
});
