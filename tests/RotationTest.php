<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Publicala\Jwks\InvalidToken;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\KeySetUnavailable;
use Publicala\Jwks\Verifier;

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
    expect(Cache::get('jwks:'.hash('sha256', '3600:'.KEY_URL)))->toHaveCount(1)->each->toStartWith('-----BEGIN PUBLIC KEY-----');
    $token = $next->sign('analytics', 7200, 'report+jwt');
    expect(fn () => verifier()->verify($token))->toThrow(InvalidToken::class);
    $this->travel(28)->seconds();
    expect(fn () => verifier()->verify($token))->toThrow(InvalidToken::class);
    Http::assertSentCount(1);
    $this->travel(3)->seconds();
    expect(verifier()->verify($token))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('sees keys published by a concurrent worker', function (int $misses, ?string $outcome) {
    [$pem, $public] = keyPair();
    $issuer = new Issuer('primary', $pem);
    $id = $issuer->jwks()['keys'][0]['kid'];
    $key = 'jwks:'.hash('sha256', '3600:'.KEY_URL);
    Event::listen(CacheMissed::class, function (CacheMissed $event) use ($key, $id, $public, &$misses, $outcome): void {
        if ($event->key === $key && --$misses === 0) {
            Cache::put($key, [$id => $public], 60);
            if ($outcome !== null) {
                Cache::put($key.':refresh', $outcome, 30);
            }
        }
    });
    expect(verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt')))->toHaveKey('jti');
    Http::assertNothingSent();
})->with([
    'before the lock' => [1, 'succeeded'],
    'before the lock and a later failure' => [1, 'failed'],
    'under the lock' => [2, 'succeeded'],
    'under the lock without an outcome' => [2, null],
]);

it('does not follow redirects or repeatedly fetch a failed endpoint', function () {
    Http::fake([KEY_URL => Http::response('', 302, ['Location' => 'https://other.example'])]);
    $token = (new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt');
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class)
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(1);
});

it('reports a key as unverifiable, never as invalid, after a failed refresh', function () {
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->pushStatus(503)]);
    $known = $old->sign('analytics', 7200, 'report+jwt');
    $unknown = $next->sign('analytics', 7200, 'report+jwt');
    verifier()->verify($known);
    $this->travel(31)->seconds();

    expect(fn () => verifier()->verify($unknown))->toThrow(KeySetUnavailable::class)
        ->and(fn () => verifier()->verify($unknown))->toThrow(KeySetUnavailable::class)
        ->and(verifier()->verify($known))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('limits requests when the store cannot write the keys', function () {
    Cache::extend('unwritable', fn () => Cache::repository(new class extends ArrayStore
    {
        public function put($key, $value, $seconds)
        {
            return ! is_array($value) && parent::put($key, $value, $seconds);
        }
    }));
    config(['cache.stores.unwritable' => ['driver' => 'unwritable'], 'cache.default' => 'unwritable']);
    $issuer = new Issuer('primary', keyPair()[0]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    publishKeys($issuer);

    expect(verifier()->verify($token))->toHaveKey('jti')
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(1);
});

it('refreshes when v0.1.0 left a cooldown without an outcome', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $key = 'jwks:'.hash('sha256', '3600:'.KEY_URL);
    Cache::put($key, ['old' => keyPair()[1]], 3600);
    Cache::put($key.':refresh', true, 30);
    publishKeys($issuer);
    expect(verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt')))->toHaveKey('jti');
});

it('reports malformed JSON whatever decoding flags the application sets', function () {
    $flags = Response::$defaultJsonDecodingFlags;
    Response::$defaultJsonDecodingFlags = JSON_THROW_ON_ERROR;
    Http::fake([KEY_URL => Http::response('{"keys":')]);

    try {
        expect(fn () => verifier()->verify((new Issuer('primary', keyPair()[0]))->sign('analytics', 60, 'report+jwt')))->toThrow(KeySetUnavailable::class);
    } finally {
        Response::$defaultJsonDecodingFlags = $flags;
    }
});

it('reports connection errors separately from invalid tokens', function () {
    Http::fake([KEY_URL => Http::failedConnection()]);
    verifier()->verify((new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt'));
})->throws(KeySetUnavailable::class);

it('reports an error response that breaks off as an unavailable key set', function () {
    Http::fake([KEY_URL => fn () => throw Http::failedRequest(status: 503)]);
    verifier()->verify((new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt'));
})->throws(KeySetUnavailable::class);

it('refuses an error response without reading its body', function () {
    $body = FnStream::decorate(Utils::streamFor(), ['__toString' => fn () => throw new RuntimeException('Unreadable body')]);
    Http::fake([KEY_URL => Http::response($body, 503)]);
    verifier()->verify((new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt'));
})->throws(KeySetUnavailable::class);

it('refreshes as soon as a short cache expires', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', cacheSeconds: 10);
    publishKeys($issuer);
    $this->freezeTime();
    Event::listen(KeyWritten::class, fn (KeyWritten $event) => is_array($event->value) ? $this->travel(500)->milliseconds() : null);

    $verifier->verify($token);
    $this->travel(9700)->milliseconds();

    expect($verifier->verify($token))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('ignores keys for other algorithms and uses', function (array $other) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $key = $issuer->jwks()['keys'][0];
    Http::fake([KEY_URL => Http::response(['keys' => [$other + $key, $key]])]);
    expect(verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt')))->toHaveKey('jti');
})->with([
    'algorithm' => [['alg' => 'ES384']],
    'type' => [['kty' => 'RSA']],
    'curve' => [['crv' => 'P-384']],
    'use' => [['use' => 'enc']],
]);

it('rejects unusable key documents', function (Closure $document) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $valid = (new Issuer('primary', keyPair()[0]))->jwks()['keys'][0];
    Http::fake([KEY_URL => Http::response(['keys' => $document($issuer->jwks()['keys'][0], $valid)])]);
    verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt'));
})->with([
    'empty' => [fn (): array => []],
    'not a list' => [fn (array $key): array => ['first' => $key]],
    'too many' => [fn (array $key): array => array_map(fn (int $id): array => ['kid' => (string) $id] + $key, range(1, 33))],
    'too large' => [fn (array $key): array => [$key + ['x5c' => [str_repeat('a', 65536)]]]],
    'no signing key' => [fn (array $key): array => [['use' => 'enc'] + $key]],
    'no ID' => [fn (array $key, array $valid): array => [['kid' => ''] + $key, $valid]],
    'long ID' => [fn (array $key, array $valid): array => [['kid' => str_repeat('a', 129)] + $key, $valid]],
    'duplicate' => [fn (array $key): array => [$key, $key]],
    'private' => [fn (array $key, array $valid): array => [$key + ['d' => 'private'], $valid]],
    'other operation' => [fn (array $key, array $valid): array => [$key + ['key_ops' => ['sign']], $valid]],
    'short coordinate' => [fn (array $key, array $valid): array => [['x' => 'short'] + $key, $valid]],
    'x type' => [fn (array $key, array $valid): array => [['x' => [$key['x']]] + $key, $valid]],
    'y type' => [fn (array $key, array $valid): array => [['y' => [$key['y']]] + $key, $valid]],
    'point off the curve' => [fn (array $key, array $valid): array => [['x' => str_repeat('A', 43), 'y' => str_repeat('A', 43)] + $key, $valid]],
])->throws(KeySetUnavailable::class);

it('reports a lock timeout without fetching outside the lock', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    Cache::shouldReceive('get')->andReturnNull();
    Cache::shouldReceive('lock->block')->andThrow(new LockTimeoutException);
    expect(fn () => verifier()->verify($issuer->sign('analytics', 60, 'report+jwt')))->toThrow(KeySetUnavailable::class);
    Http::assertNothingSent();
});

it('uses keys stored by the time the wait for the lock runs out', function () {
    [$pem, $public] = keyPair();
    $issuer = new Issuer('primary', $pem);
    $key = 'jwks:'.hash('sha256', '3600:'.KEY_URL);
    Cache::shouldReceive('get')->with($key)->andReturn(null, null, [$issuer->jwks()['keys'][0]['kid'] => $public]);
    Cache::shouldReceive('get')->with($key.':refresh')->andReturnNull();
    Cache::shouldReceive('lock->block')->andThrow(new LockTimeoutException);
    expect(verifier()->verify($issuer->sign('analytics', 60, 'report+jwt')))->toHaveKey('jti');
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
