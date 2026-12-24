<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use DateInterval;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Token\Builder;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

final readonly class Issuer
{
    private InMemory $key;

    /** @var list<array<string, string>> */
    private array $keys;

    public function __construct(
        private string $issuer,
        #[SensitiveParameter] string $privatePem,
        string ...$additionalPublicPems,
    ) {
        $key = openssl_pkey_get_private($privatePem);

        if ($key === false || $privatePem === '' || trim($issuer) === '') {
            throw new InvalidArgumentException('An issuer and a P-256 private key are required.');
        }

        $this->key = InMemory::plainText($privatePem);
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
            'x' => (new JoseEncoder)->base64UrlEncode(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => (new JoseEncoder)->base64UrlEncode(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)),
        ];

        return $point + [
            'kid' => (new JoseEncoder)->base64UrlEncode(hash('sha256', json_encode($point, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), true)),
            'alg' => 'ES256',
            'use' => 'sig',
        ];
    }

    /** @return array{keys: list<array<string, string>>} */
    public function jwks(): array
    {
        return ['keys' => $this->keys];
    }

    public function response(int $maxAgeSeconds = 300): JsonResponse
    {
        if ($maxAgeSeconds < 0) {
            throw new InvalidArgumentException('Negative cache duration.');
        }

        return new JsonResponse($this->jwks(), headers: [
            'Content-Type' => 'application/jwk-set+json',
            'Cache-Control' => 'public, max-age='.$maxAgeSeconds,
        ]);
    }

    /** @param  array<string, mixed>  $claims */
    public function sign(
        string $audience,
        int $lifetimeSeconds,
        string $type,
        #[SensitiveParameter] ?string $subject = null,
        #[SensitiveParameter] array $claims = [],
    ): string {
        if (trim($audience) === '' || trim($type) === '' || $lifetimeSeconds < 1 || $lifetimeSeconds > 86400 || ($subject !== null && trim($subject) === '')) {
            throw new InvalidArgumentException('Expected a lifetime of 1 to 86400 seconds and non-empty identifiers.');
        }

        if (array_intersect(array_keys($claims), ['iss', 'aud', 'sub', 'iat', 'exp', 'nbf', 'jti'])) {
            throw new InvalidArgumentException('Registered claims are reserved.');
        }

        $now = Carbon::now()->toImmutable();
        $builder = (new Builder(new JoseEncoder, ChainedFormatter::withUnixTimestampDates()))
            ->withHeader('kid', $this->keys[0]['kid'])
            ->withHeader('typ', $type)
            ->issuedBy($this->issuer)
            ->permittedFor($audience)
            ->identifiedBy(Str::uuid()->toString())
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($now->add(new DateInterval("PT{$lifetimeSeconds}S")));

        if ($subject !== null) {
            $builder = $builder->relatedTo($subject);
        }

        foreach ($claims as $name => $value) {
            if (! is_string($name) || $name === '') {
                throw new InvalidArgumentException('Expected a non-empty claim name.');
            }

            $builder = $builder->withClaim($name, $value);
        }

        return $builder->getToken(new Sha256, $this->key)->toString();
    }
}
