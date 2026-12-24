<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use Lcobucci\JWT\Signer\Key\InMemory;

/** @internal */
final readonly class RemoteKeySet
{
    // RFC 5480 SubjectPublicKeyInfo for an uncompressed P-256 point, followed by X and Y.
    private const string P256_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';

    private string $cacheKey;

    public function __construct(private string $url, private int $cacheSeconds)
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false || ! str_starts_with($url, 'https://') || parse_url($url, PHP_URL_USER) !== null) {
            throw new InvalidArgumentException('Configure an HTTPS JWKS URL without credentials.');
        }

        if ($cacheSeconds < 1) {
            throw new InvalidArgumentException('The cache duration must be positive.');
        }

        $this->cacheKey = 'jwks:'.hash('sha256', $cacheSeconds.':'.$url);
    }

    public function find(string $kid): InMemory
    {
        $keys = Cache::get($this->cacheKey);

        if (! isset($keys[$kid])) {
            try {
                // A worker may have filled the cache between the first read and the cooldown check.
                $keys = Cache::has($this->cacheKey.':refresh')
                    ? Cache::get($this->cacheKey)
                    : Cache::lock($this->cacheKey.':lock', 10)->block(5, fn (): ?array => $this->refresh($kid));
            } catch (LockTimeoutException $e) {
                throw new KeySetUnavailable('Cannot retrieve the public keys.', previous: $e);
            }
        }

        if ($keys === null) {
            throw new KeySetUnavailable('Key refresh temporarily unavailable.');
        }

        if (! isset($keys[$kid])) {
            throw new InvalidToken('Unrecognized signing key.');
        }

        return InMemory::plainText($keys[$kid]);
    }

    /** @return array<string, string>|null */
    private function refresh(string $kid): ?array
    {
        $keys = Cache::get($this->cacheKey);

        // Another worker may have refreshed while this request waited for the lock.
        if (isset($keys[$kid]) || Cache::has($this->cacheKey.':refresh')) {
            return $keys;
        }

        try {
            $fresh = $this->fetch();
            Cache::put($this->cacheKey, $fresh, $this->cacheSeconds);

            return $fresh;
        } finally {
            Cache::put($this->cacheKey.':refresh', true, min(30, $this->cacheSeconds));
        }
    }

    /** @return array<string, string> */
    private function fetch(): array
    {
        try {
            $response = Http::accept('application/jwk-set+json, application/json')
                ->withoutRedirecting()
                ->connectTimeout(2)
                ->timeout(4)
                ->get($this->url);
        } catch (ConnectionException $e) {
            throw new KeySetUnavailable('Cannot reach the key endpoint.', previous: $e);
        }

        if (! $response->ok() || strlen($response->body()) > 65536) {
            throw new KeySetUnavailable('Expected HTTP 200 and a key set of at most 64 KiB.');
        }

        return $this->publicKeys($response->json('keys'));
    }

    /** @return array<string, string> */
    private function publicKeys(mixed $document): array
    {
        if (! is_array($document) || ! array_is_list($document) || $document === [] || count($document) > Profile::MAX_KEYS) {
            throw new KeySetUnavailable('Expected a list of 1 to 32 public keys.');
        }

        $keys = [];
        foreach ($document as $jwk) {
            $kid = $jwk['kid'] ?? null;

            if (! is_string($kid) || $kid === '' || strlen($kid) > 128 || isset($keys[$kid])) {
                throw new KeySetUnavailable('Expected distinct key IDs.');
            }

            if (($jwk['alg'] ?? null) !== 'ES256' || ($jwk['kty'] ?? null) !== 'EC'
                || ($jwk['crv'] ?? null) !== 'P-256' || ($jwk['use'] ?? null) !== 'sig'
                || array_key_exists('d', $jwk) || (array_key_exists('key_ops', $jwk) && $jwk['key_ops'] !== ['verify'])) {
                throw new KeySetUnavailable('Expected public ES256 signing keys.');
            }

            foreach (['x', 'y'] as $member) {
                if (! is_string($jwk[$member] ?? null) || ! preg_match('/^[a-zA-Z0-9_-]{43}$/D', $jwk[$member])) {
                    throw new KeySetUnavailable('Invalid P-256 coordinate.');
                }
            }

            $point = base64_decode(strtr($jwk['x'], '-_', '+/')).base64_decode(strtr($jwk['y'], '-_', '+/'));
            $der = hex2bin(self::P256_PREFIX).$point;
            $pem = "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der), 64, "\n").'-----END PUBLIC KEY-----';
            if (openssl_pkey_get_public($pem) === false) {
                throw new KeySetUnavailable('Invalid public key.');
            }

            $keys[$kid] = $pem;
        }

        return $keys;
    }
}
