# Changelog

## v0.6.1

- Contributors need Composer 2.11 or later. Dependency updates wait 14 days after each release. Applications that install this package keep their own Composer requirements and update policy.

## v0.6.0

- Add `Verifier::checkKeySet()` to check the published keys during deployment without reading or changing the verifier cache.

## v0.5.0

- Remove the `refreshOnUnknownKey` argument from `Verifier`. Omit it when upgrading. If you enabled early refreshes, publish each replacement key in advance and wait for both HTTP and verifier caches to expire before signing with it.

## v0.4.0

- Refuse unknown key IDs while the cached keys are fresh. Publish replacement keys before signing with them and allow all caches to expire. Set `refreshOnUnknownKey: true` on `Verifier` to retain early refreshes.

## v0.3.0

- Add `reason` to `InvalidToken`, an `InvalidTokenReason` that says why the token was refused. The constructor of `InvalidToken` now requires it.
- Give each reason its own message. A wrong issuer and a wrong audience shared one, and so did a malformed token and a wrong signature, and the lifetime rules. The verifier accepts and refuses the same tokens as before.

## v0.2.0

- Keep verifying with the last keys fetched, for up to 24 hours, while the issuer does not answer (the connection fails, or the status is 5xx or 429). Before, every token failed with `KeySetUnavailable` when the cached keys expired during an outage. The verifier logs a warning each time it finds the issuer in that state.
- Add `outageMaxAgeSeconds` to `Verifier` to change that limit. Pass 0 to keep the behavior of v0.1, which never accepts expired keys.
- Store the key set under a new cache key. The keys are fetched again after the upgrade.

## v0.1.1

- Keep the private key out of the output of `dd()`, `dump()` and `var_export()`, which printed the PEM of an `Issuer`.
- Refuse a `file://` path as the private key. OpenSSL read the file again for each signature, so replacing it under a running worker produced tokens that no published key verifies.
- Throw `KeySetUnavailable` for an unknown key ID during the whole cooldown of a failed refresh. After the first attempt, the verifier threw `InvalidToken` for tokens it could not check.
- Throw `KeySetUnavailable` when an error response from the key endpoint breaks off, or when its JSON is malformed and the application decodes with `JSON_THROW_ON_ERROR`. Other exceptions escaped before.
- Refresh as soon as the keys expire when `cacheSeconds` is 30 or less. The cooldown of a successful refresh could outlive them and make the verifier throw `KeySetUnavailable`.
- Use the keys another worker stored when the wait for its lock runs out.
- Ignore keys for other algorithms and uses in a key set, as RFC 7517 recommends. One such key made the whole set unavailable.

## v0.1.0

- Issue short-lived ES256 tokens and publish a rotating P-256 JSON Web Key Set.
- Verify signatures and token claims against an explicitly configured issuer, audience and key endpoint.
- Cache public keys in Laravel and limit refreshes on unknown key IDs.

## Versioning

Follow semantic versioning. Introduce a new top version with each change to the package surface.
