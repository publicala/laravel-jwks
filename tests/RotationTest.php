<?php

declare(strict_types=1);

use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Publicala\Jwks\InvalidToken;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\KeySetUnavailable;

it('prepublishes a key and stops accepting a retired one after the cache expires', function () {
    [$a] = keyPair();
    [$b, $public] = keyPair();
    $first = new Issuer('primary', $a, $public);
    $last = new Issuer('primary', $b);
    $old = $first->sign('analytics', 7200, 'report+jwt');
    $new = $last->sign('analytics', 7200, 'report+jwt');
    Http::fake([KEY_URL => Http::sequence()->push($first->jwks())->push($last->jwks())]);
    verifier()->verify($old);
    verifier()->verify($new);
    Http::assertSentCount(1);

    $this->travel(61)->minutes();
    expect(fn () => verifier()->verify($old))->toThrow(InvalidToken::class);
    verifier()->verify($new);
    Http::assertSentCount(2);
});

it('limits early refreshes for unknown IDs and serializes only public keys', function () {
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->push($next->jwks())]);
    verifier()->verify($old->sign('analytics', 7200, 'report+jwt'));
    $token = $next->sign('analytics', 7200, 'report+jwt');
    expect(fn () => verifier()->verify($token))->toThrow(InvalidToken::class);
    Http::assertSentCount(1);
    $this->travel(61)->seconds();
    expect(verifier()->verify($token))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('sees keys published by a concurrent worker', function (bool $cooldown) {
    [$pem, $public] = keyPair();
    $issuer = new Issuer('primary', $pem);
    $id = $issuer->jwks()['keys'][0]['kid'];
    $key = 'jwks:'.hash('sha256', '3600:'.KEY_URL);
    Event::listen(CacheMissed::class, function (CacheMissed $event) use ($key, $id, $public, $cooldown): void {
        if ($event->key === $key) {
            Cache::put($key, [$id => $public], 60);
            if ($cooldown) {
                Cache::put($key.':refresh', true, 30);
            }
        }
    });
    expect(verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt')))->toHaveKey('jti');
    Http::assertNothingSent();
})->with(['under lock' => false, 'during cooldown' => true]);

it('does not follow redirects or repeatedly fetch a failed endpoint', function () {
    Http::fake([KEY_URL => Http::response('', 302, ['Location' => 'https://other.example'])]);
    $token = (new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt');
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class)
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(1);
});

it('reports connection errors separately from invalid tokens', function () {
    Http::fake([KEY_URL => Http::failedConnection()]);
    verifier()->verify((new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt'));
})->throws(KeySetUnavailable::class);

it('rejects unusable key documents', function (string $problem) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $key = $issuer->jwks()['keys'][0];
    $keys = match ($problem) {
        'empty' => [],
        'duplicate' => [$key, $key],
        'private' => [$key + ['d' => 'private']],
        'wrong use' => [['use' => 'enc'] + $key],
        'malformed' => [['x' => 'short'] + $key],
        'invalid point' => [['x' => str_repeat('A', 43), 'y' => str_repeat('A', 43)] + $key],
    };
    Http::fake([KEY_URL => Http::response(['keys' => $keys])]);
    verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt'));
})->with(['empty', 'duplicate', 'private', 'wrong use', 'malformed', 'invalid point'])->throws(KeySetUnavailable::class);

it('reports a lock timeout without fetching outside the lock', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    Cache::shouldReceive('get')->andReturnNull();
    Cache::shouldReceive('has')->andReturnFalse();
    Cache::shouldReceive('lock->block')->andThrow(new LockTimeoutException);
    expect(fn () => verifier()->verify($issuer->sign('analytics', 60, 'report+jwt')))->toThrow(KeySetUnavailable::class);
    Http::assertNothingSent();
});

it('refuses expired keys when the issuer is unavailable', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->pushStatus(503)]);
    verifier()->verify($token);
    $this->travel(61)->minutes();
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(2);
});
