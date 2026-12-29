# Laravel JWKS

Issue short-lived ES256 JWTs in one Laravel application and verify them in another. Only the issuer needs the private key. Verifiers fetch public keys from a configured HTTPS endpoint and cache them through Laravel.

This package uses [lcobucci/jwt](https://github.com/lcobucci/jwt) and OpenSSL. It supplies a narrow token profile, a Laravel JSON response and a shared refresh policy. Your application owns identities, authorization, replay protection and login sessions.

## Install

Use PHP 8.4 or later with OpenSSL and Sodium, Laravel 12 or 13 and a shared cache store with atomic locks and consistent reads. The package requires `lcobucci/jwt` 5.6.2 or later in the 5.x series. Install from GitHub with Composer.

```bash
composer config repositories.publicala-jwks vcs https://github.com/publicala/laravel-jwks
composer require publicala/laravel-jwks:^0.6
```

## Publish keys and issue tokens

Keep the active P-256 private key in a secret store. Mount the PEM outside the web root and configure its path in the issuing application. Pass the contents of the PEM to the issuer. It refuses a `file://` path. Use a distinct key per issuer and environment.

```php
use Publicala\Jwks\Issuer;

// In a service provider's register method
$this->app->singleton(Issuer::class, fn () => new Issuer(
    issuer: 'primary',
    privatePem: file_get_contents(config('services.signing.key_path')),
));
```

Publish the public key set on a stateless route. The package registers no routes or middleware.

```php
use Illuminate\Support\Facades\Route;
use Publicala\Jwks\Issuer;

Route::get('/.well-known/jwks.json', fn (Issuer $issuer) => $issuer->response());
```

The issuer signs with its active key. Its key ID is the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint. Use a separate audience and token type for each purpose.

```php
$token = $issuer->sign(
    audience: 'analytics',
    lifetimeSeconds: 120,
    subject: '42',
    claims: ['account' => 7],
    type: 'report+jwt',
);
```

The issuer sets iat and nbf to the same instant, sets exp from a lifetime of 1 to 86400 seconds and generates a unique jti. It reserves iss, aud, sub, iat, exp, nbf and jti. A token holds at most 16 KiB. Tokens are signed and readable. Keep private data out of claims, logs and URLs.

## Verify at the receiving application

Set the expected issuer, audience, type and JWKS URL in trusted configuration. Use the same values across releases of a single protocol.

```php
use Publicala\Jwks\InvalidToken;
use Publicala\Jwks\KeySetUnavailable;
use Publicala\Jwks\Verifier;

$verifier = new Verifier(
    issuer: 'primary',
    audience: 'analytics',
    jwksUrl: 'https://issuer.example/.well-known/jwks.json',
    maxLifetimeSeconds: 120,
    type: 'report+jwt',
);

try {
    $claims = $verifier->verify($request->bearerToken() ?? '');
} catch (InvalidToken) {
    abort(401);
} catch (KeySetUnavailable) {
    abort(503);
}
```

Nested claims come back as objects, so `['account' => ['id' => 7]]` is read as `$claims['account']->id`. Lists stay arrays. Send large identifiers as strings, because an integer beyond the PHP range comes back as a rounded float.

`InvalidToken` means the token is refused. Its `reason` is an `InvalidTokenReason`, for your logs or to tell an expired token from the rest. `Expired` and `NotYetValid` mean that the token breaks no other rule: only the clock refuses it. Do not send the reason to the caller. `KeySetUnavailable` means the verifier could not get the keys to check it, so the same token can pass later. An exception from the cache store is not wrapped.

Validate application claims before authorizing a request. Check the subject and account against the requested resource. For a one-time operation, atomically consume an issuer-scoped unique identifier until expiry. A successful verification alone permits repeated use of a token during its lifetime.

The protected header must contain only alg (ES256), kid and an explicit typ. The verifier requires an exact issuer, an exact type and one matching audience, as a string or singleton array. It requires a non-empty string jti and numeric iat and exp, checks nbf when present and enforces the configured lifetime. Set requireSubject to true for user tokens. Keep clocks synchronized. Set leewaySeconds to allow 0 to 60 seconds of clock skew per verifier. The default is zero. Include this tolerance when retaining one-time IDs.

## Check the key endpoint

During deployment, call `$verifier->checkKeySet()` to fetch the configured HTTPS endpoint once and apply the same key checks as verification. It returns normally on success and throws `KeySetUnavailable` on an unavailable endpoint or an invalid set. It neither reads nor updates the verifier cache, even during an outage.

Run this check on demand. Each call makes a network request. To confirm that the issuer signs with a published key and the claims match your policy, verify a token separately.

## Rotation

The endpoint serves up to 32 keys in at most 64 KiB. The verifier uses the ones with kty EC, crv P-256, alg ES256 and use sig, and ignores the rest. Each key it uses needs a distinct kid of at most 128 bytes and both public coordinates. Its key_ops, when present, must be `["verify"]`. A malformed one, or a set without any, makes the key set unavailable. During rotation, pass additional **public** PEMs after the active private PEM.

```php
$before = new Issuer('primary', $currentPrivate, $nextPublic);
$after = new Issuer('primary', $nextPrivate, $currentPublic);
```

1. Publish the next public key alongside the current key. A long-lived worker keeps the keys it started with, so restart the issuing workers in every step that changes them.
2. Wait for all HTTP and application caches to refresh. Account for each cache layer. By default allow 300 seconds for the HTTP response plus 3600 seconds for the verifier. Set maxAgeSeconds on response() and cacheSeconds on the verifier to adjust.
3. Switch the signing key and keep publishing the old public key.
4. Wait for the last token signed with the old key to expire including clock tolerance, then remove the old public key.

The verifier uses the configured endpoint only and refuses redirects. While the cached keys are fresh, the verifier refuses an unknown key ID with `InvalidTokenReason::UnknownKey` without waiting for a lock or contacting the issuer. A cold or expired cache still requires a refresh. Workers share a lock. After a failed refresh, they wait 30 seconds or `cacheSeconds`, whichever is shorter, before retrying.

When the issuer does not answer (the connection fails, or the status is 5xx or 429), the verifier keeps using the last keys it fetched until they are 24 hours old. It logs a warning each time it finds the issuer in that state. Any other answer without a usable key set ends that: the key set is unavailable as soon as the cached keys expire, also in a later outage. Set outageMaxAgeSeconds on the verifier to change the limit. With 0, the verifier never accepts expired keys.

To revoke a compromised key, stop publishing it, purge any HTTP cache in front of the endpoint and clear each verifier's cached key set. Otherwise, a verifier can keep accepting the key until its next successful refresh, up to `cacheSeconds` or, during an outage, `outageMaxAgeSeconds` when longer.

## Development

Use Node.js 22+ for the Web Crypto interoperability test. Run `composer update`, then `composer test`, `composer test:types` and `composer test:lint`. The CI matrix also requires 100% line coverage with PCOV. Tests generate temporary keys in memory and fake outbound HTTP. Versioned changelog entries drive GitHub releases.

## License

[MIT](LICENSE)
