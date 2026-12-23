// A DPoP proof is checked for the free things (htm, htu, iat, jti, key size)
// before its key is imported and its signature verified.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { buildServer, post, body, ISSUER } from './helpers/server.js';

const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');

function forged(jwk, claims, alg = 'RS256') {
  const payload = {
    jti: `${Math.random()}`,
    htm: 'POST',
    htu: `${ISSUER}/token`,
    iat: Math.floor(Date.now() / 1000),
    ...claims,
  };
  return `${b64({ typ: 'dpop+jwt', alg, jwk })}.${b64(payload)}.${Buffer.alloc(256).toString('base64url')}`;
}

const rsaJwk = (() => {
  const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
  return { kty: 'RSA', n: jwk.n, e: jwk.e };
})();

async function tokenWith(proof) {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'spa',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://spa/cb'],
        grantTypes: ['refresh_token'],
      },
    ],
  });
  const req = post({ grant_type: 'refresh_token', client_id: 'spa', refresh_token: 'x' });
  return server.token({ ...req, headers: { ...req.headers, dpop: proof } });
}

test('a proof bound to another request is refused before its signature is checked', async () => {
  for (const [claims, reason] of [
    [{ htm: 'GET' }, /htm/],
    [{ htu: 'https://elsewhere.example.com/token' }, /htu/],
    [{ iat: Math.floor(Date.now() / 1000) - 3600 }, /iat/],
    [{ jti: undefined }, /jti/],
  ]) {
    const res = await tokenWith(forged(rsaJwk, claims));
    assert.equal(res.status, 400);
    assert.equal(body(res).error, 'invalid_dpop_proof');
    assert.match(body(res).error_description, reason);
  }
});

test('an RSA proof key with an oversized exponent or modulus is refused before import', async () => {
  const bigE = { ...rsaJwk, e: Buffer.alloc(5, 0xff).toString('base64url') };
  const bigN = { ...rsaJwk, n: Buffer.alloc(513, 0xc1).toString('base64url') };
  for (const jwk of [bigE, bigN]) {
    const res = await tokenWith(forged(jwk, {}));
    assert.equal(body(res).error, 'invalid_dpop_proof');
    assert.match(body(res).error_description, /RSA key/);
  }
});
