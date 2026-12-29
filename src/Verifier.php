<?php

declare(strict_types=1);

namespace Publicala\Jwks;

use Illuminate\Support\Carbon;
use InvalidArgumentException;
use JsonException;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Ecdsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use SensitiveParameter;

final readonly class Verifier
{
    private RemoteKeySet $keys;

    public function __construct(
        private string $issuer,
        private string $audience,
        string $jwksUrl,
        private int $maxLifetimeSeconds,
        private string $type,
        int $cacheSeconds = 3600,
        private int $leewaySeconds = 0,
        private bool $requireSubject = false,
        int $outageMaxAgeSeconds = 86400,
    ) {
        if (trim($issuer) === '' || trim($audience) === '' || trim($type) === '' || $maxLifetimeSeconds < 1
            || $maxLifetimeSeconds > Profile::MAX_LIFETIME || $leewaySeconds < 0 || $leewaySeconds > 60) {
            throw new InvalidArgumentException('Invalid token policy.');
        }

        $this->keys = new RemoteKeySet($jwksUrl, $cacheSeconds, $outageMaxAgeSeconds);
    }

    /**
     * Fetch and validate the published keys without reading or updating the verifier cache.
     *
     * @throws KeySetUnavailable
     */
    public function checkKeySet(): void
    {
        $this->keys->fetch();
    }

    /** @return array<string, mixed> */
    public function verify(#[SensitiveParameter] string $token): array
    {
        if (strlen($token) > Profile::MAX_TOKEN_BYTES || ! preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}$/D', $token)) {
            throw new InvalidToken('Malformed ES256 token.', InvalidTokenReason::Malformed);
        }

        try {
            $encoder = new JoseEncoder;
            $parsed = (new Parser($encoder))->parse($token);
            // Preserve the wire types. The parser supplies a default typ and normalizes dates and aud.
            [$head, $body] = explode('.', $token);
            $header = json_decode($encoder->base64UrlDecode($head), true);
            // The parser accepts names that an object cannot hold, so this decode can fail on its own.
            $claims = (array) json_decode($encoder->base64UrlDecode($body), flags: JSON_THROW_ON_ERROR);
        } catch (JwtException|JsonException) {
            throw new InvalidToken('Malformed token.', InvalidTokenReason::Malformed);
        }

        $kid = $header['kid'] ?? null;
        if (! is_string($kid) || $kid === '' || strlen($kid) > 128
            || ($header['alg'] ?? null) !== 'ES256' || ($header['typ'] ?? null) !== $this->type
            || array_diff(array_keys($header), ['alg', 'kid', 'typ'])) {
            throw new InvalidToken('Unexpected token header.', InvalidTokenReason::UnexpectedHeader);
        }

        try {
            (new SignedWith(new Sha256, $this->keys->find($kid)))->assert($parsed);
        } catch (JwtException) {
            throw new InvalidToken('Invalid signature.', InvalidTokenReason::InvalidSignature);
        }

        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new InvalidToken('Unexpected issuer.', InvalidTokenReason::UnexpectedIssuer);
        }

        $audience = $claims['aud'] ?? null;
        if ($audience !== $this->audience && $audience !== [$this->audience]) {
            throw new InvalidToken('Unexpected audience.', InvalidTokenReason::UnexpectedAudience);
        }

        if (! is_string($claims['jti'] ?? null) || trim($claims['jti']) === '') {
            throw new InvalidToken('Missing token ID.', InvalidTokenReason::MissingTokenId);
        }

        if (($this->requireSubject || array_key_exists('sub', $claims)) && (! is_string($claims['sub'] ?? null) || trim($claims['sub']) === '')) {
            throw new InvalidToken('Invalid subject.', InvalidTokenReason::InvalidSubject);
        }

        $issued = $this->date($claims['iat'] ?? null);
        $expires = $this->date($claims['exp'] ?? null);
        $start = array_key_exists('nbf', $claims) ? $this->date($claims['nbf']) : $issued;
        $now = (float) Carbon::now()->format('U.u');

        if ($expires <= max($issued, $start) || round($expires - $issued, 6) > $this->maxLifetimeSeconds) {
            throw new InvalidToken('Invalid token lifetime.', InvalidTokenReason::InvalidLifetime);
        }

        if (max($issued, $start) > $now + $this->leewaySeconds) {
            throw new InvalidToken('The token is not valid yet.', InvalidTokenReason::NotYetValid);
        }

        if ($expires <= $now - $this->leewaySeconds) {
            throw new InvalidToken('The token expired.', InvalidTokenReason::Expired);
        }

        return $claims;
    }

    private function date(mixed $value): float
    {
        if ((! is_int($value) && ! is_float($value)) || ! is_finite($value)) {
            throw new InvalidToken('Expected a numeric date.', InvalidTokenReason::InvalidDate);
        }

        return (float) $value;
    }
}
