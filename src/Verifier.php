<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use DomainException;
use Firebase\JWT\JWT;
use InvalidArgumentException;
use SensitiveParameter;
use TypeError;
use UnexpectedValueException;

final readonly class Verifier
{
    private RemoteKeySet $keys;

    public function __construct(
        private string $issuer,
        private string $audience,
        string $jwksUrl,
        private int $maxLifetimeSeconds,
        private string $type = 'JWT',
        int $cacheSeconds = 3600,
    ) {
        if (trim($issuer) === '' || trim($audience) === '' || trim($type) === '' || $maxLifetimeSeconds < 1) {
            throw new InvalidArgumentException('Configure issuer, audience, type and maximum lifetime.');
        }

        $this->keys = new RemoteKeySet($jwksUrl, $cacheSeconds);
    }

    /** @return array<string, mixed> */
    public function verify(#[SensitiveParameter] string $token): array
    {
        $kid = $this->keyId($token);
        $key = $this->keys->find($kid);

        try {
            $claims = (array) JWT::decode($token, $key);
        } catch (UnexpectedValueException|DomainException|InvalidArgumentException|TypeError) {
            throw new InvalidToken('Invalid or expired token.');
        }

        $audience = $claims['aud'] ?? null;
        if (($claims['iss'] ?? null) !== $this->issuer || ($audience !== $this->audience && $audience !== [$this->audience])) {
            throw new InvalidToken('Unexpected issuer or audience.');
        }

        $issued = $this->date($claims['iat'] ?? null);
        $expires = $this->date($claims['exp'] ?? null);
        $start = array_key_exists('nbf', $claims) ? $this->date($claims['nbf']) : $issued;
        $now = microtime(true);

        if ($issued > $now || $start > $now || $expires <= $now || round($expires - $issued, 6) > $this->maxLifetimeSeconds) {
            throw new InvalidToken('Invalid token lifetime.');
        }

        return $claims;
    }

    private function date(mixed $value): float
    {
        if ((! is_int($value) && ! is_float($value)) || ! is_finite($value)) {
            throw new InvalidToken('Expected a numeric date.');
        }

        return (float) $value;
    }

    private function keyId(#[SensitiveParameter] string $token): string
    {
        if (strlen($token) > 16384 || ! preg_match('/^([A-Za-z0-9_-]+)\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{86}$/D', $token, $parts)) {
            throw new InvalidToken('Malformed ES256 token.');
        }

        $header = json_decode(JWT::urlsafeB64Decode($parts[1]), true);
        $kid = $header['kid'] ?? null;

        if (! is_string($kid) || $kid === '' || strlen($kid) > 128
            || ($header['alg'] ?? null) !== 'ES256' || ($header['typ'] ?? null) !== $this->type
            || array_diff(array_keys($header), ['alg', 'kid', 'typ'])) {
            throw new InvalidToken('Unexpected token header.');
        }

        return $kid;
    }
}
