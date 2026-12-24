<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use Firebase\JWT\JWT;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Str;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

final readonly class Issuer
{
    private OpenSSLAsymmetricKey $key;

    /** @var list<array<string, string>> */
    private array $keys;

    public function __construct(
        private string $issuer,
        #[SensitiveParameter] string $privatePem,
        string ...$additionalPublicPems,
    ) {
        $key = openssl_pkey_get_private($privatePem);

        if ($key === false || trim($issuer) === '') {
            throw new InvalidArgumentException('An issuer and a P-256 private key are required.');
        }

        $this->key = $key;
        $keys = [self::publicJwk($key)];

        foreach ($additionalPublicPems as $pem) {
            $public = openssl_pkey_get_public($pem);
            if ($public === false) {
                throw new InvalidArgumentException('Expected a P-256 public key.');
            }

            $keys[] = self::publicJwk($public);
        }

        if (count(array_unique(array_column($keys, 'kid'))) !== count($keys)) {
            throw new InvalidArgumentException('Duplicate key.');
        }

        $this->keys = $keys;
    }

    /** @return array<string, string> */
    private static function publicJwk(OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['ec']['curve_name'] ?? null) !== 'prime256v1') {
            throw new InvalidArgumentException('Expected a P-256 key.');
        }

        // RFC 7638 orders the public members lexicographically. OpenSSL may omit leading zero bytes.
        $point = [
            'crv' => 'P-256',
            'kty' => 'EC',
            'x' => JWT::urlsafeB64Encode(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => JWT::urlsafeB64Encode(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)),
        ];

        return $point + [
            'kid' => JWT::urlsafeB64Encode(hash('sha256', json_encode($point, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), true)),
            'alg' => 'ES256',
            'use' => 'sig',
        ];
    }

    /** @return array{keys: list<array<string, string>>} */
    public function jwks(): array
    {
        return ['keys' => $this->keys];
    }

    public function response(): JsonResponse
    {
        return new JsonResponse($this->jwks(), headers: [
            'Content-Type' => 'application/jwk-set+json',
            'Cache-Control' => 'public, max-age=3600',
        ]);
    }

    /** @param  array<string, mixed>  $claims */
    public function sign(
        string $audience,
        int $lifetimeSeconds,
        ?string $subject = null,
        array $claims = [],
        string $type = 'JWT',
    ): string {
        if (trim($audience) === '' || trim($type) === '' || $lifetimeSeconds < 1 || ($subject !== null && trim($subject) === '')) {
            throw new InvalidArgumentException('Expected a positive lifetime and non-empty token identifiers.');
        }

        if (array_intersect(array_keys($claims), ['iss', 'aud', 'sub', 'iat', 'exp', 'nbf', 'jti'])) {
            throw new InvalidArgumentException('Registered claims are reserved.');
        }

        $now = time();
        $payload = [
            'iss' => $this->issuer,
            'aud' => $audience,
            'iat' => $now,
            'exp' => $now + $lifetimeSeconds,
            'jti' => (string) Str::uuid(),
        ];

        if ($subject !== null) {
            $payload['sub'] = $subject;
        }

        return JWT::encode($payload + $claims, $this->key, 'ES256', $this->keys[0]['kid'], ['typ' => $type]);
    }
}
