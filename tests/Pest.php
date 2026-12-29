<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Orchestra\Testbench\TestCase;
use Publicala\Jwks\InvalidToken;
use Publicala\Jwks\InvalidTokenReason;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\Verifier;

pest()->extend(TestCase::class)->beforeEach(function (): void {
    Http::preventStrayRequests();
})->in('.');

const KEY_URL = 'https://issuer.example/.well-known/jwks.json';
const TOKEN_ISSUER = 'primary';
const TOKEN_AUDIENCE = 'analytics';
const TOKEN_TYPE = 'report+jwt';

function keyPair(string $curve = 'prime256v1'): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    openssl_pkey_export($key, $private);

    return [$private, openssl_pkey_get_details($key)['key']];
}

function verifier(string $url = KEY_URL): Verifier
{
    return new Verifier(TOKEN_ISSUER, TOKEN_AUDIENCE, $url, 7200, TOKEN_TYPE);
}

function cacheKey(): string
{
    return 'jwks:'.hash('sha256', '3600:86400:'.KEY_URL);
}

function refusal(string $token, ?Verifier $verifier = null): ?InvalidTokenReason
{
    try {
        ($verifier ?? verifier())->verify($token);
    } catch (InvalidToken $refused) {
        return $refused->reason;
    }

    return null;
}

/** @param  array<string, string>  $keys */
function storedKeys(array $keys, int $freshSeconds = 3600): array
{
    return [
        'keys' => $keys,
        'fresh_until' => now()->addSeconds($freshSeconds)->getTimestampMs(),
        'usable_until' => now()->addDay()->getTimestampMs(),
    ];
}

function publishKeys(Issuer $issuer): void
{
    Http::fake([KEY_URL => Http::response($issuer->jwks())]);
}
