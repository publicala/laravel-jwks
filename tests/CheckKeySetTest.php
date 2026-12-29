<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Publicala\Jwks\InvalidTokenReason;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\KeySetUnavailable;

it('checks the published keys without priming the cache or starting a cooldown', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->pushStatus(503)]);
    $verifier = verifier();

    $verifier->checkKeySet();

    expect(Cache::has(cacheKey()))->toBeFalse()
        ->and(Cache::has(cacheKey().':refresh'))->toBeFalse()
        ->and(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(2);
    expect(Cache::has(cacheKey().':refresh'))->toBeFalse();
});

it('keeps the active verifier cache across rotation, malformed keys and an outage', function () {
    $current = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    $published = $next->jwks();
    $duplicate = $published['keys'][0];
    Http::fake([KEY_URL => Http::sequence()
        ->push($current->jwks())
        ->push($published)
        ->push(['keys' => [$duplicate, $duplicate]])
        ->pushStatus(503)]);
    $verifier = verifier();
    $token = $current->sign('analytics', 120, 'report+jwt');
    $verifier->verify($token);
    $keys = Cache::get(cacheKey());
    $cooldown = Cache::get(cacheKey().':refresh');

    $verifier->checkKeySet();
    expect(Cache::get(cacheKey()))->toBe($keys);
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);
    expect(fn () => $verifier->checkKeySet())->toThrow(KeySetUnavailable::class);

    expect(Cache::get(cacheKey()))->toBe($keys)
        ->and(Cache::get(cacheKey().':refresh'))->toBe($cooldown)
        ->and(refusal($token, $verifier))->toBeNull()
        ->and(refusal($next->sign('analytics', 120, 'report+jwt'), $verifier))->toBe(InvalidTokenReason::UnknownKey);
    Http::assertSentCount(4);
});
