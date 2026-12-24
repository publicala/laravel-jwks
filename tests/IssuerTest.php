<?php

declare(strict_types=1);

use Firebase\JWT\JWT;
use Illuminate\Support\Str;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Publicala\Jwks\Issuer;

it('publishes the active key followed by a public rotation key', function () {
    [$private, $public] = keyPair();
    [$next, $nextPublic] = keyPair();
    $issuer = new Issuer('primary', $private, $nextPublic);
    $response = $issuer->response();
    [$first, $second] = $response->getData(true)['keys'];

    expect($response->headers->get('Content-Type'))->toBe('application/jwk-set+json')
        ->and($response->getMaxAge())->toBe(3600)
        ->and($first)->toHaveKeys(['kid', 'kty', 'crv', 'alg', 'use', 'x', 'y'])->toHaveCount(7)
        ->and($first['kid'])->toBe(JWT::urlsafeB64Encode(hash('sha256', json_encode([
            'crv' => 'P-256', 'kty' => 'EC', 'x' => $first['x'], 'y' => $first['y'],
        ], JSON_THROW_ON_ERROR), true)))
        ->and($second)->toBe((new Issuer('primary', $next))->jwks()['keys'][0]);

    $token = (new Parser(new JoseEncoder))->parse($issuer->sign('analytics', 120, '42', ['account' => 7]));
    (new SignedWith(new Sha256, InMemory::plainText($public)))->assert($token);

    expect($token->headers()->get('kid'))->toBe($first['kid'])
        ->and($token->claims()->get('iss'))->toBe('primary')
        ->and($token->claims()->get('aud'))->toBe(['analytics'])
        ->and($token->claims()->get('sub'))->toBe('42')
        ->and($token->claims()->get('account'))->toBe(7)
        ->and(Str::isUuid($token->claims()->get('jti')))->toBeTrue();
});

it('refuses invalid signing material and duplicate slots', function () {
    [$key, $public] = keyPair();
    expect(fn () => new Issuer('primary', $public))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Issuer('primary', keyPair('secp384r1')[0]))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Issuer('primary', $key, 'invalid'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Issuer('primary', $key, $public))->toThrow(InvalidArgumentException::class);
});

it('reserves registered claims', function (string $claim) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $issuer->sign('analytics', 60, claims: [$claim => 'override']);
})->with(['iss', 'aud', 'sub', 'iat', 'exp', 'jti', 'nbf'])->throws(InvalidArgumentException::class);

it('requires a lifetime and identifiers', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    expect(fn () => $issuer->sign('analytics', 0))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign(' ', 60))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign('analytics', 60, ''))->toThrow(InvalidArgumentException::class);
});
