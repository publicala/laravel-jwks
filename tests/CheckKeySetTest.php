<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Publicala\Jwks\InvalidTokenReason;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\KeySetUnavailable;

it('checks the endpoint without consulting or updating the verifier cache', function () {
    $issuer = new Issuer(TOKEN_ISSUER, keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->push(['keys' => []])->pushStatus(503)]);
    Cache::shouldReceive('get', 'lock', 'put', 'forget')->never();
    $verifier = verifier();

    $verifier->checkKeySet();
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(3);
});

it('keeps the active verifier cache across rotation, malformed keys and an outage', function () {
    $current = new Issuer(TOKEN_ISSUER, keyPair()[0]);
    $next = new Issuer(TOKEN_ISSUER, keyPair()[0]);
    $published = $next->jwks();
    $duplicate = $published['keys'][0];
    Http::fake([KEY_URL => Http::sequence()
        ->push($current->jwks())
        ->push($published)
        ->push(['keys' => [$duplicate, $duplicate]])
        ->pushStatus(503)]);
    $verifier = verifier();
    $token = $current->sign(TOKEN_AUDIENCE, 120, TOKEN_TYPE);
    $verifier->verify($token);

    $verifier->checkKeySet();
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);

    expect(refusal($token, $verifier))->toBeNull()
        ->and(refusal($next->sign(TOKEN_AUDIENCE, 120, TOKEN_TYPE), $verifier))->toBe(InvalidTokenReason::UnknownKey);
    Http::assertSentCount(4);
});
