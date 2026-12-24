<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;

/** @internal */
final readonly class RemoteKeySet
{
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

    public function find(string $kid): Key
    {
        $keys = Cache::get($this->cacheKey);

        if (! isset($keys[$kid])) {
            try {
                $keys = Cache::lock($this->cacheKey.':lock', 10)
                    ->block(5, fn (): array => $this->refresh($kid));
            } catch (LockTimeoutException $e) {
                throw new KeySetUnavailable('Cannot retrieve the public keys.', previous: $e);
            }
        }

        if (! isset($keys[$kid])) {
            throw new InvalidToken('Unrecognized signing key.');
        }

        return new Key($keys[$kid], 'ES256');
    }

    /** @return array<string, string> */
    private function refresh(string $kid): array
    {
        $keys = Cache::get($this->cacheKey);

        // Another worker may have refreshed while this request waited for the lock.
        if (isset($keys[$kid])) {
            return $keys;
        }

        if (! Cache::add($this->cacheKey.':refresh', true, min(30, $this->cacheSeconds))) {
            return $keys ?? throw new KeySetUnavailable('Key refresh temporarily unavailable.');
        }

        try {
            $response = Http::accept('application/jwk-set+json, application/json')
                ->withoutRedirecting()
                ->connectTimeout(2)
                ->timeout(4)
                ->get($this->url);
        } catch (ConnectionException $e) {
            throw new KeySetUnavailable('Cannot reach the key endpoint.', previous: $e);
        }

        if (! $response->ok()) {
            throw new KeySetUnavailable('The key endpoint did not return HTTP 200.');
        }

        $keys = $this->publicKeys($response->json('keys'));
        Cache::put($this->cacheKey, $keys, $this->cacheSeconds);

        return $keys;
    }

    /** @return array<string, string> */
    private function publicKeys(mixed $document): array
    {
        if (! is_array($document) || ! array_is_list($document) || $document === [] || count($document) > 32) {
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

            $pem = JWK::parseKey($jwk)?->getKeyMaterial();
            if (! is_string($pem) || openssl_pkey_get_public($pem) === false) {
                throw new KeySetUnavailable('Invalid public key.');
            }

            $keys[$kid] = $pem;
        }

        return $keys;
    }
}
