import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { describe, it } from 'node:test';

import { exportJWK, thumbprint } from '@exortek/jwk';
import { sign } from '@exortek/jwt';
import { makeSigner } from '@exortek/shared/test-helpers/oidc-stub';

import { createProvider } from '../src/index.js';

const ISSUER = 'https://auth.example.com';
const USERINFO = `${ISSUER}/userinfo`;

async function dpopKey() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = await exportJWK(publicKey);
  const jkt = await thumbprint(jwk);
  /** A DPoP proof for `token` at `htu` (RFC 9449 §4.2). */
  const proof = (token, { htm = 'GET', htu = USERINFO } = {}) =>
    sign(
      {
        jti: randomUUID(),
        htm,
        htu,
        iat: Math.floor(Date.now() / 1000),
        ath: createHash('sha256').update(token).digest('base64url'),
      },
      privateKey,
      { alg: 'ES256', header: { typ: 'dpop+jwt', jwk } },
    );
  return { jkt, proof };
}

async function makeProvider(resolve) {
  const signer = await makeSigner();
  return createProvider({
    issuer: ISSUER,
    signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
    jwks: [signer.publicJwk],
    endpoints: { authorization: '/authorize', token: '/token' },
    grantTypes: ['authorization_code', 'refresh_token'],
    authMethods: ['client_secret_basic'],
    claims: { supported: ['sub', 'email'] },
    userinfo: { resolve },
  });
}

const request = (authorization, dpop, method = 'GET') => ({
  method,
  url: '/userinfo',
  headers: { authorization, ...(dpop ? { dpop } : {}) },
});

describe('UserInfo with a DPoP-bound access token', () => {
  it('refuses the token presented as Bearer', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));

    const res = await provider.userinfoHandler()(request('Bearer bound-token'));

    assert.equal(res.status, 401);
    assert.match(res.headers['www-authenticate'], /^DPoP /);
    assert.match(res.headers['www-authenticate'], /invalid_token/);
  });

  it('answers the DPoP scheme with a valid proof', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));

    const res = await provider.userinfoHandler()(request('DPoP bound-token', await key.proof('bound-token')));

    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.body).sub, 'alice');
  });

  it('accepts POST with a proof for POST', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));

    const proof = await key.proof('bound-token', { htm: 'POST' });
    const res = await provider.userinfoHandler()(request('DPoP bound-token', proof, 'POST'));

    assert.equal(res.status, 200);
  });

  it('refuses the DPoP scheme without a proof', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));

    const res = await provider.userinfoHandler()(request('DPoP bound-token'));

    assert.equal(res.status, 401);
    assert.match(res.headers['www-authenticate'], /^DPoP /);
  });

  it('refuses a proof for another URL, another token, another method or another key', async () => {
    const key = await dpopKey();
    const other = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));
    const handler = provider.userinfoHandler();

    const proofs = [
      await key.proof('bound-token', { htu: `${ISSUER}/other` }),
      await key.proof('another-token'),
      await key.proof('bound-token', { htm: 'POST' }),
      await other.proof('bound-token'),
    ];
    for (const proof of proofs) {
      const res = await handler(request('DPoP bound-token', proof));
      assert.equal(res.status, 401);
      assert.match(res.headers['www-authenticate'], /invalid_dpop_proof/);
    }
  });

  it('refuses a replayed proof', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } }));
    const handler = provider.userinfoHandler();
    const proof = await key.proof('bound-token');

    assert.equal((await handler(request('DPoP bound-token', proof))).status, 200);
    assert.equal((await handler(request('DPoP bound-token', proof))).status, 401);
  });

  it('hands the resolver the scheme and the request', async () => {
    const key = await dpopKey();
    const seen = [];
    const provider = await makeProvider((token, context) => {
      seen.push({ token, scheme: context?.scheme, dpop: context?.req?.header('dpop') });
      return { sub: 'alice', scope: 'openid', cnf: { jkt: key.jkt } };
    });
    const proof = await key.proof('bound-token');

    await provider.userinfoHandler()(request('DPoP bound-token', proof));

    assert.deepEqual(seen, [{ token: 'bound-token', scheme: 'DPoP', dpop: proof }]);
  });
});

describe('UserInfo with a DPoP-bound JWT and a resolver that returns no cnf', () => {
  async function boundJwt(jkt) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    return sign({ sub: 'alice', scope: 'openid', cnf: { jkt } }, privateKey, { alg: 'ES256' });
  }

  it('refuses the token presented as Bearer', async () => {
    const key = await dpopKey();
    const token = await boundJwt(key.jkt);
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid' }));

    const res = await provider.userinfoHandler()(request(`Bearer ${token}`));

    assert.equal(res.status, 401);
    assert.match(res.headers['www-authenticate'], /^DPoP /);
  });

  it('answers the DPoP scheme with a proof by the key in the token', async () => {
    const key = await dpopKey();
    const token = await boundJwt(key.jkt);
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid' }));

    const res = await provider.userinfoHandler()(request(`DPoP ${token}`, await key.proof(token)));

    assert.equal(res.status, 200);
  });
});

describe('UserInfo with an unbound access token', () => {
  it('keeps answering Bearer', async () => {
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid' }));

    const res = await provider.userinfoHandler()(request('Bearer plain-token'));

    assert.equal(res.status, 200);
  });

  it('refuses the DPoP scheme for a token that is not DPoP-bound', async () => {
    const key = await dpopKey();
    const provider = await makeProvider(() => ({ sub: 'alice', scope: 'openid' }));

    const res = await provider.userinfoHandler()(request('DPoP plain-token', await key.proof('plain-token')));

    assert.equal(res.status, 401);
  });
});

describe('UserInfo CORS', () => {
  it('allows the DPoP header in a preflight', async () => {
    const provider = await makeProvider(() => null);

    const res = await provider.userinfoHandler()({ method: 'OPTIONS', url: '/userinfo', headers: {} });

    assert.match(res.headers['access-control-allow-headers'], /\bDPoP\b/);
  });
});
