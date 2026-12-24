<?php

declare(strict_types=1);

use Illuminate\Support\Str;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Psr\Clock\ClockInterface;
use Publicala\Jwks\Issuer;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;

it('publishes the active key followed by a public rotation key', function () {
    [$private, $public] = keyPair();
    [$next, $nextPublic] = keyPair();
    $issuer = new Issuer('primary', $private, $nextPublic);
    $response = $issuer->response();
    [$first, $second] = $response->getData(true)['keys'];

    expect($response->headers->get('Content-Type'))->toBe('application/jwk-set+json')
        ->and($response->getMaxAge())->toBe(300)
        ->and($first)->toHaveKeys(['kid', 'kty', 'crv', 'alg', 'use', 'x', 'y'])->toHaveCount(7)
        ->and($first['kid'])->toBe((new JoseEncoder)->base64UrlEncode(hash('sha256', json_encode([
            'crv' => 'P-256', 'kty' => 'EC', 'x' => $first['x'], 'y' => $first['y'],
        ], JSON_THROW_ON_ERROR), true)))
        ->and($second)->toBe((new Issuer('primary', $next))->jwks()['keys'][0]);

    $token = (new Parser(new JoseEncoder))->parse($issuer->sign('analytics', 120, 'report+jwt', '42', ['account' => 7]));
    (new SignedWith(new Sha256, InMemory::plainText($public)))->assert($token);

    (new StrictValidAt(new class implements ClockInterface
    {
        public function now(): DateTimeImmutable
        {
            return new DateTimeImmutable;
        }
    }))->assert($token);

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
    $issuer->sign('analytics', 60, 'report+jwt', claims: [$claim => 'override']);
})->with(['iss', 'aud', 'sub', 'iat', 'exp', 'jti', 'nbf'])->throws(InvalidArgumentException::class);

it('requires a lifetime and identifiers', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    expect(fn () => $issuer->sign('analytics', 0, 'report+jwt'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign(' ', 60, 'report+jwt'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign('analytics', 60, 'report+jwt', ''))->toThrow(InvalidArgumentException::class);
});

it('rejects invalid publication, lifetime and claim settings', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    expect(fn () => $issuer->response(-1))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign('analytics', 86401, 'report+jwt'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign('analytics', 60, 'report+jwt', claims: ['' => 1]))->toThrow(InvalidArgumentException::class);
});

it('keeps signing material out of dumps and serialized jobs', function () {
    $issuer = new Issuer('primary', keyPair()[0]);

    expect((new CliDumper)->dump((new VarCloner)->cloneVar($issuer), true))->toContain($issuer->jwks()['keys'][0]['kid'])->not->toContain('PRIVATE KEY')
        ->and(print_r($issuer, true))->not->toContain('PRIVATE KEY')
        ->and(var_export($issuer, true))->not->toContain('PRIVATE KEY')
        ->and(fn () => serialize($issuer))->toThrow(LogicException::class);
});

it('requires the contents of the private key instead of its path', function () {
    $path = tempnam(sys_get_temp_dir(), 'jwks');
    file_put_contents($path, keyPair()[0]);

    try {
        expect(fn () => new Issuer('primary', 'file://'.$path))->toThrow(InvalidArgumentException::class, 'instead of its path');
    } finally {
        unlink($path);
    }
});

it('stays within the limits enforced by the verifier', function () {
    [$private, $public] = keyPair();
    $issuer = new Issuer('primary', $private);
    expect(fn () => new Issuer('primary', $private, ...array_fill(0, 32, $public)))->toThrow(InvalidArgumentException::class)
        ->and(fn () => $issuer->sign('analytics', 60, 'report+jwt', claims: ['data' => str_repeat('a', 16384)]))->toThrow(InvalidArgumentException::class);
});
