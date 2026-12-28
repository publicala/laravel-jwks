<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Events\CacheMissed;
use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Client\Request;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Publicala\Jwks\InvalidTokenReason;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\KeySetUnavailable;
use Publicala\Jwks\Verifier;

function storeWithFailingWrites(): ArrayStore
{
    $store = new class extends ArrayStore
    {
        public bool $fails = false;

        public bool $throws = false;

        public function put($key, $value, $seconds)
        {
            throw_if($this->throws && is_array($value), RuntimeException::class, 'The store refuses writes');

            return ! ($this->fails && is_array($value)) && parent::put($key, $value, $seconds);
        }
    };
    Cache::extend('failing', fn () => Cache::repository($store));
    config(['cache.stores.failing' => ['driver' => 'failing'], 'cache.default' => 'failing']);

    return $store;
}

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
    expect(refusal($old))->toBe(InvalidTokenReason::UnknownKey);
    verifier()->verify($new);
    Http::assertSentCount(2);
});

it('refuses unknown keys without taking the refresh lock until the keys expire', function () {
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->push($next->jwks())]);
    $known = $old->sign('analytics', 7200, 'report+jwt');
    $unknown = $next->sign('analytics', 7200, 'report+jwt');
    verifier()->verify($known);

    $this->travel(31)->seconds();
    Cache::lock(cacheKey().':lock', 10)->get(function () use ($unknown): void {
        expect(refusal($unknown))->toBe(InvalidTokenReason::UnknownKey);
    });
    expect(refusal($unknown))->toBe(InvalidTokenReason::UnknownKey)
        ->and(verifier()->verify($known))->toHaveKey('jti');
    Http::assertSentCount(1);

    $this->travel(60)->minutes();
    expect(verifier()->verify($unknown))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('limits early refreshes for unknown IDs and serializes only public keys', function () {
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', refreshOnUnknownKey: true);
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->push($next->jwks())]);
    $verifier->verify($old->sign('analytics', 7200, 'report+jwt'));
    expect(Cache::get(cacheKey())['keys'])->toHaveCount(1)->each->toStartWith('-----BEGIN PUBLIC KEY-----');
    $token = $next->sign('analytics', 7200, 'report+jwt');
    expect(refusal($token, $verifier))->toBe(InvalidTokenReason::UnknownKey);
    $this->travel(28)->seconds();
    expect(refusal($token, $verifier))->toBe(InvalidTokenReason::UnknownKey);
    Http::assertSentCount(1);
    $this->travel(3)->seconds();
    expect($verifier->verify($token))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('sees keys published by a concurrent worker', function (int $misses, ?string $outcome) {
    [$pem, $public] = keyPair();
    $issuer = new Issuer('primary', $pem);
    $id = $issuer->jwks()['keys'][0]['kid'];
    Event::listen(CacheMissed::class, function (CacheMissed $event) use ($id, $public, &$misses, $outcome): void {
        if ($event->key === cacheKey() && --$misses === 0) {
            Cache::put(cacheKey(), storedKeys([$id => $public]), 3600);
            if ($outcome !== null) {
                Cache::put(cacheKey().':refresh', $outcome, 30);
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

it('uses a fresh set from another worker to refuse an unknown key before the refresh outcome is stored', function () {
    [, $public] = keyPair();
    $issuer = new Issuer('primary', keyPair()[0]);
    Event::listen(CacheMissed::class, function (CacheMissed $event) use ($public): void {
        if ($event->key === cacheKey()) {
            Cache::put(cacheKey(), storedKeys(['other' => $public]), 3600);
        }
    });

    expect(refusal($issuer->sign('analytics', 7200, 'report+jwt')))->toBe(InvalidTokenReason::UnknownKey);
    Http::assertNothingSent();
});

it('does not follow redirects or repeatedly fetch a failed endpoint', function () {
    Http::fake([KEY_URL => Http::response('', 302, ['Location' => 'https://other.example'])]);
    $token = (new Issuer('primary', keyPair()[0]))->sign('analytics', 7200, 'report+jwt');
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class)
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(1);
});

it('reports a key as unverifiable, never as invalid, after a failed refresh', function () {
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', refreshOnUnknownKey: true);
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->pushStatus(503)]);
    $known = $old->sign('analytics', 7200, 'report+jwt');
    $unknown = $next->sign('analytics', 7200, 'report+jwt');
    $verifier->verify($known);
    $this->travel(31)->seconds();

    expect(fn () => $verifier->verify($unknown))->toThrow(KeySetUnavailable::class)
        ->and(fn () => $verifier->verify($unknown))->toThrow(KeySetUnavailable::class)
        ->and($verifier->verify($known))->toHaveKey('jti');
    Http::assertSentCount(2);
});

it('limits requests when the store cannot write the keys', function () {
    storeWithFailingWrites()->fails = true;
    $issuer = new Issuer('primary', keyPair()[0]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    publishKeys($issuer);

    expect(verifier()->verify($token))->toHaveKey('jti')
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(1);
});

it('drops the previous keys when the store cannot replace them', function (bool $refused, string $failure) {
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', refreshOnUnknownKey: true);
    $store = storeWithFailingWrites();
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    $second = $refused ? Http::response('', 404) : Http::response($next->jwks());
    Http::fake([KEY_URL => Http::sequence([Http::response($old->jwks()), $second])->whenEmpty(Http::response('', 503))]);
    $verify = fn (Issuer $issuer): array => $verifier->verify($issuer->sign('analytics', 7200, 'report+jwt'));
    $verify($old);

    $store->{$failure} = true;
    $this->travel(31)->seconds();
    rescue(fn () => $verify($next), report: false);

    $store->{$failure} = false;
    $this->travel(31)->seconds();
    expect(fn () => $verify($old))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(3);
})->with(['replaced' => false, 'refused' => true])->with(['fails', 'throws']);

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

it('reads the cache again when the wait for the lock runs out', function (int $freshSeconds, ?string $outcome, bool $verifies) {
    [$pem, $public] = keyPair();
    $issuer = new Issuer('primary', $pem);
    $token = $issuer->sign('analytics', 60, 'report+jwt');
    $stored = [];
    Cache::shouldReceive('get')->andReturnUsing(function (string $key) use (&$stored): array|string|null {
        return $stored[$key] ?? null;
    });
    Cache::shouldReceive('lock->block')->andReturnUsing(function () use (&$stored, $issuer, $public, $freshSeconds, $outcome): never {
        $stored = [cacheKey() => storedKeys([$issuer->jwks()['keys'][0]['kid'] => $public], $freshSeconds), cacheKey().':refresh' => $outcome];

        throw new LockTimeoutException;
    });
    $verifies
        ? expect(verifier()->verify($token))->toHaveKey('jti')
        : expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertNothingSent();
})->with([
    'fresh keys' => [60, 'succeeded', true],
    'expired keys in an outage' => [-60, 'outage', true],
    'expired keys after a refusal' => [-60, 'failed', false],
    'expired keys without an outcome' => [-60, null, false],
]);

it('verifies with the last keys for a day while the issuer does not answer', function (Closure $outage) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $answer = Http::response($issuer->jwks());
    $requests = 0;
    Http::fake([KEY_URL => function (Request $request) use (&$answer, &$requests) {
        $requests++;

        return value($answer, $request);
    }]);
    Log::spy();
    $verify = fn (): array => verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt'));
    $this->freezeTime();
    $verify();
    $answer = $outage();

    $this->travel(61)->minutes();
    expect($verify())->toHaveKey('jti')->and($verify())->toHaveKey('jti')
        ->and($requests)->toBe(2);
    Log::shouldHaveReceived('warning')->once();

    $this->travel(24 * 60 - 61 - 1)->minutes();
    expect($verify())->toHaveKey('jti');

    $this->travel(1)->minutes();
    expect($verify)->toThrow(KeySetUnavailable::class);
})->with([
    'server error' => [fn () => Http::response('', 503)],
    'too many requests' => [fn () => Http::response('', 429)],
    'no connection' => [fn () => Http::failedConnection()],
    'broken response' => [fn () => fn () => throw Http::failedRequest(status: 502)],
]);

it('refuses expired keys when the issuer answers without a usable key set', function (Closure $refusal) {
    $issuer = new Issuer('primary', keyPair()[0]);
    $answer = Http::response($issuer->jwks());
    $requests = 0;
    Http::fake([KEY_URL => function (Request $request) use (&$answer, &$requests) {
        $requests++;

        return value($answer, $request);
    }]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    verifier()->verify($token);
    $answer = $refusal();
    $this->travel(61)->minutes();
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class)
        ->and(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class)
        ->and($requests)->toBe(2);

    $answer = Http::response('', 503);
    $this->travel(31)->seconds();
    expect(fn () => verifier()->verify($token))->toThrow(KeySetUnavailable::class);
})->with([
    'not found' => [fn () => Http::response('', 404)],
    'broken refusal' => [fn () => fn () => throw Http::failedRequest(status: 403)],
    'redirect' => [fn () => Http::response('', 302, ['Location' => 'https://other.example'])],
    'no keys' => [fn () => Http::response(['keys' => []])],
    'another document' => [fn () => Http::response('<html></html>')],
]);

it('refuses expired keys at once when no age is allowed during an outage', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->pushStatus(503)]);
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', outageMaxAgeSeconds: 0);
    $verifier->verify($token);
    $this->travel(61)->minutes();
    expect(fn () => $verifier->verify($token))->toThrow(KeySetUnavailable::class);
    Http::assertSentCount(2);
});

it('keeps a retired key out of a later outage', function () {
    $old = new Issuer('primary', keyPair()[0]);
    $next = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($old->jwks())->pushStatus(503)->push($next->jwks())->whenEmpty(Http::response('', 503))]);
    $verify = fn (Issuer $issuer): array => verifier()->verify($issuer->sign('analytics', 7200, 'report+jwt'));
    $verify($old);
    $this->travel(61)->minutes();
    $verify($old);

    $this->travel(31)->seconds();
    expect(refusal($old->sign('analytics', 7200, 'report+jwt')))->toBe(InvalidTokenReason::UnknownKey);
    $this->travel(61)->minutes();
    expect(fn () => $verify($old))->toThrow(KeySetUnavailable::class)
        ->and(fn () => $verify($old))->toThrow(KeySetUnavailable::class)
        ->and($verify($next))->toHaveKey('jti');
});

it('ends the use of expired keys when a refusal arrives before they expire', function () {
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', refreshOnUnknownKey: true);
    $issuer = new Issuer('primary', keyPair()[0]);
    $unknown = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->pushStatus(404)->whenEmpty(Http::response('', 503))]);
    $verify = fn (Issuer $issuer): array => $verifier->verify($issuer->sign('analytics', 7200, 'report+jwt'));
    $this->travelTo(now()->startOfSecond()->addMilliseconds(100));
    $verify($issuer);
    $this->travel(40_800)->milliseconds();
    expect(fn () => $verify($unknown))->toThrow(KeySetUnavailable::class)
        ->and($verify($issuer))->toHaveKey('jti');

    $this->travel(3_559_700)->milliseconds();
    expect(fn () => $verify($issuer))->toThrow(KeySetUnavailable::class);
});

it('logs an outage whichever key ID meets it first', function () {
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', refreshOnUnknownKey: true);
    $issuer = new Issuer('primary', keyPair()[0]);
    $unknown = new Issuer('primary', keyPair()[0]);
    Http::fake([KEY_URL => Http::sequence()->push($issuer->jwks())->whenEmpty(Http::response('', 503))]);
    Log::spy();
    $verify = fn (Issuer $issuer): array => $verifier->verify($issuer->sign('analytics', 7200, 'report+jwt'));
    $verify($issuer);
    $this->travel(3595)->seconds();
    expect(fn () => $verify($unknown))->toThrow(KeySetUnavailable::class);
    $this->travel(6)->seconds();
    expect($verify($issuer))->toHaveKey('jti');
    Log::shouldHaveReceived('warning')->once();
});

it('keeps the keys for their whole cache lifetime', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    publishKeys($issuer);
    $verifier = new Verifier('primary', 'analytics', KEY_URL, 7200, 'report+jwt', cacheSeconds: 1);
    $token = $issuer->sign('analytics', 7200, 'report+jwt');
    $this->travelTo(now()->addSecond()->startOfSecond()->addMilliseconds(990));
    $verifier->verify($token);
    $this->travel(990)->milliseconds();
    $verifier->verify($token);
    Http::assertSentCount(1);
});
