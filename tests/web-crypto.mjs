import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';

const { subtle } = webcrypto;
const { jwk, token } = JSON.parse(readFileSync(0, 'utf8'));
const [header, payload, signature] = token.split('.');
const curve = { name: 'ECDSA', namedCurve: 'P-256' };
const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

const key = await subtle.importKey('jwk', jwk, curve, false, ['verify']);
assert(await subtle.verify(algorithm, key, Buffer.from(signature, 'base64url'), Buffer.from(header + '.' + payload)));
assert.equal(JSON.parse(Buffer.from(header, 'base64url')).kid, jwk.kid);
const { crv, kty, x, y } = jwk;
const hash = await subtle.digest('SHA-256', Buffer.from(JSON.stringify({ crv, kty, x, y })));
assert.equal(Buffer.from(hash).toString('base64url'), jwk.kid);

const pair = await subtle.generateKey(curve, true, ['sign', 'verify']);
const publicKey = await subtle.exportKey('jwk', pair.publicKey);
const meta = { kid: 'sample', alg: 'ES256' };
const now = Math.floor(Date.now() / 1000);
const claims = { iss: 'primary', aud: ['analytics'], iat: now, exp: now + 60, jti: 'from-js', sub: '42' };
const input = encode({ ...meta, typ: 'report+jwt' }) + '.' + encode(claims);
const signed = await subtle.sign(algorithm, pair.privateKey, Buffer.from(input));
console.log(JSON.stringify({
    keys: [{ ...publicKey, ...meta, use: 'sig' }],
    token: input + '.' + Buffer.from(signed).toString('base64url'),
}));
