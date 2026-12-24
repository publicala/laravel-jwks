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
use LogicException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;
use SensitiveParameterValue;

final readonly class Issuer
{
    /** @var non-empty-string */
    private string $issuer;

    // Dumpers read private properties even when a class declares __debugInfo().
    private SensitiveParameterValue $privatePem;

    /** @var list<array<string, string>> */
    private array $keys;

    public function __construct(
        string $issuer,
        #[SensitiveParameter] string $privatePem,
        string ...$additionalPublicPems,
    ) {
        // OpenSSL would read a path again for every signature, so a replaced file would no longer match the key ID.
        if (str_starts_with($privatePem, 'file://')) {
            throw new InvalidArgumentException('Expected the contents of the private key instead of its path.');
        }

        $key = openssl_pkey_get_private($privatePem);

        if ($key === false || trim($issuer) === '') {
            throw new InvalidArgumentException('An issuer and a P-256 private key are required.');
        }

        if (count($additionalPublicPems) >= Profile::MAX_KEYS) {
            throw new InvalidArgumentException('Cannot publish more than 32 keys.');
        }

        $this->issuer = $issuer;
        $this->privatePem = new SensitiveParameterValue($privatePem);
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
        $encoder = new JoseEncoder;
        $point = [
            'crv' => 'P-256',
            'kty' => 'EC',
            'x' => $encoder->base64UrlEncode(str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT)),
            'y' => $encoder->base64UrlEncode(str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)),
        ];

        return $point + [
            'kid' => $encoder->base64UrlEncode(hash('sha256', json_encode($point, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), true)),
            'alg' => 'ES256',
            'use' => 'sig',
        ];
    }

    /** @return array{keys: list<array<string, string>>} */
    public function jwks(): array
    {
        return ['keys' => $this->keys];
    }

    public function __serialize(): never
    {
        throw new LogicException('A signing key cannot be serialized.');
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

    /** @param  array<array-key, mixed>  $claims */
    public function sign(
        string $audience,
        int $lifetimeSeconds,
        string $type,
        #[SensitiveParameter] ?string $subject = null,
        #[SensitiveParameter] array $claims = [],
    ): string {
        if (trim($audience) === '' || trim($type) === '' || $lifetimeSeconds < 1 || $lifetimeSeconds > Profile::MAX_LIFETIME || ($subject !== null && trim($subject) === '')) {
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

        $token = $builder->getToken(new Sha256, InMemory::plainText($this->privatePem->getValue()))->toString();
        if (strlen($token) > Profile::MAX_TOKEN_BYTES) {
            throw new InvalidArgumentException('Token exceeds 16 KiB.');
        }

        return $token;
    }
}
