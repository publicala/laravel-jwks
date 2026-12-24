# Changelog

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
