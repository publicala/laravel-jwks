<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Orchestra\Testbench\TestCase;
use Publicala\Jwks\Issuer;
use Publicala\Jwks\Verifier;

pest()->extend(TestCase::class)->beforeEach(function (): void {
    Http::preventStrayRequests();
})->in('.');

const KEY_URL = 'https://issuer.example/.well-known/jwks.json';

function keyPair(string $curve = 'prime256v1'): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    openssl_pkey_export($key, $private);

    return [$private, openssl_pkey_get_details($key)['key']];
}

function verifier(string $url = KEY_URL): Verifier
{
    return new Verifier('primary', 'analytics', $url, 7200, 'report+jwt');
}

function cacheKey(): string
{
    return 'jwks:'.hash('sha256', '3600:'.KEY_URL);
}

function publishKeys(Issuer $issuer): void
{
    Http::fake([KEY_URL => Http::response($issuer->jwks())]);
}
