<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Publicala\Jwks\Issuer;
use Symfony\Component\Process\Process;

it('exchanges ES256 signatures and public keys with Web Crypto in both directions', function () {
    $issuer = new Issuer('primary', keyPair()[0]);
    $process = new Process(['node', __DIR__.'/web-crypto.mjs']);
    $process->setInput(json_encode([
        'jwk' => $issuer->jwks()['keys'][0],
        'token' => $issuer->sign('analytics', 60, 'report+jwt', '42'),
    ], JSON_THROW_ON_ERROR));

    $result = json_decode($process->mustRun()->getOutput(), true, flags: JSON_THROW_ON_ERROR);
    Http::fake([KEY_URL => Http::response(['keys' => $result['keys']])]);
    expect(verifier()->verify($result['token'])['jti'])->toBe('from-js');
});
