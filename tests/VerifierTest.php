<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Support\Facades\Http;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Builder;
use Publicala\Jwks\InvalidToken;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\Verifier;

it('accepts fractional dates from an independent issuer', function () {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $now = new DateTimeImmutable('-1 second');
    $token = (new Builder(new JoseEncoder, ChainedFormatter::default()))
        ->withHeader('kid', $issuer->jwks()['keys'][0]['kid'])
        ->issuedBy('primary')->permittedFor('analytics')->issuedAt($now)
        ->expiresAt($now->modify('+120 seconds'))
        ->getToken(new Sha256, InMemory::plainText($pem));

    expect(verifier()->verify($token->toString())['iss'])->toBe('primary');
});

it('checks the signature even when the key ID is recognized', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    publishKeys($issuer);
    $token = JWT::encode(['iss' => 'primary', 'aud' => 'analytics', 'iat' => time(), 'exp' => time() + 60],
        keyPair()[0], 'ES256', $issuer->jwks()['keys'][0]['kid']);
    verifier()->verify($token);
})->throws(InvalidToken::class);

it('checks issuer, audience and lifetime on every call', function (array $overrides) {
    [$pem] = keyPair();
    $issuer = new Issuer('primary', $pem);
    publishKeys($issuer);
    $claims = $overrides + ['iss' => 'primary', 'aud' => 'analytics', 'iat' => time() - 1, 'exp' => time() + 60];
    $token = JWT::encode(array_filter($claims, fn ($value) => $value !== null), $pem, 'ES256', $issuer->jwks()['keys'][0]['kid']);
    verifier()->verify($token);
})->with([
    'wrong issuer' => [['iss' => 'other']],
    'wrong audience' => [['aud' => 'reporting']],
    'multiple audiences' => [['aud' => ['analytics', 'reporting']]],
    'missing expiry' => [['exp' => null]],
    'missing issue time' => [['iat' => null]],
    'numeric string' => [['iat' => (string) time()]],
    'expired' => [['exp' => time() - 10]],
    'too long' => [['exp' => time() + 3600]],
    'future issuance with nbf' => [['iat' => time() + 30, 'nbf' => time() - 30]],
    'not active' => [['nbf' => time() + 30]],
])->throws(InvalidToken::class);

it('pins the type and refuses malformed tokens before fetching keys', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $typed = $issuer->sign('analytics', 60, type: 'example+jwt');
    expect(fn () => verifier()->verify('broken'))->toThrow(InvalidToken::class)
        ->and(fn () => verifier()->verify($typed))->toThrow(InvalidToken::class);
    Http::assertNothingSent();
    publishKeys($issuer);
    expect((new Verifier('primary', 'analytics', KEY_URL, 120, 'example+jwt'))->verify($typed))->toHaveKey('jti');
});

it('requires trusted configuration', function () {
    expect(fn () => verifier('http://issuer.example/keys'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('', 'analytics', KEY_URL, 120))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Verifier('primary', 'analytics', KEY_URL, 120, cacheSeconds: 0))->toThrow(InvalidArgumentException::class);
});
