import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test, before, after } from 'node:test';

import { createRemoteJWKS } from '@exortek/jwks';
import { sign as jwsSign } from '@exortek/jws';
import { encode as base64urlEncode } from '@exortek/shared/base64url';

import { ErrorCode } from '../src/index.js';
import { verifyIdToken } from '../src/internal/id-token.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

let signer;
let as;
let jwks;

const CLIENT_ID = 'client-abc';

before(async () => {
  signer = await makeSigner();
  as = await startStubAS({ publicJwks: [signer.publicJwk] });
  jwks = createRemoteJWKS(as.jwksUri, { allowInsecure: true });
});

after(() => as.close());

const base = () => ({
  iss: as.issuer,
  sub: 'user-1',
  aud: CLIENT_ID,
  nonce: 'nonce-1',
});

test('verifies a well-formed id_token and returns its claims', async () => {
  const idToken = await signer.mint(base(), { expiresIn: '5m' });
  const { sub, claims } = await verifyIdToken(idToken, {
    jwks,
    issuer: as.issuer,
    clientId: CLIENT_ID,
    nonce: 'nonce-1',
  });
  assert.equal(sub, 'user-1');
  assert.equal(claims.aud, CLIENT_ID);
});

test('wrong audience → AUDIENCE_MISMATCH', async () => {
  const idToken = await signer.mint({ ...base(), aud: 'someone-else' }, { expiresIn: '5m' });
  await assert.rejects(verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.AUDIENCE_MISMATCH);
    return true;
  });
});

test('wrong issuer → ISSUER_MISMATCH', async () => {
  const idToken = await signer.mint({ ...base(), iss: 'https://evil.example' }, { expiresIn: '5m' });
  await assert.rejects(verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.ISSUER_MISMATCH);
    return true;
  });
});

test('nonce mismatch → NONCE_MISMATCH', async () => {
  const idToken = await signer.mint(base(), { expiresIn: '5m' });
  await assert.rejects(
    verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'other-nonce' }),
    err => {
      assert.equal(err.code, ErrorCode.NONCE_MISMATCH);
      return true;
    },
  );
});

test('expired token → ID_TOKEN_INVALID', async () => {
  const idToken = await signer.mint({ ...base(), exp: Math.floor(Date.now() / 1000) - 60 });
  await assert.rejects(verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.ID_TOKEN_INVALID);
    return true;
  });
});

test('tampered signature → ID_TOKEN_INVALID', async () => {
  const idToken = await signer.mint(base(), { expiresIn: '5m' });
  const parts = idToken.split('.');
  const tampered = `${parts[0]}.${parts[1]}.${'A'.repeat(parts[2].length)}`;
  await assert.rejects(verifyIdToken(tampered, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.ID_TOKEN_INVALID);
    return true;
  });
});

test('multi-audience token requires azp === clientId', async () => {
  const bad = await signer.mint({ ...base(), aud: [CLIENT_ID, 'other'], azp: 'other' }, { expiresIn: '5m' });
  await assert.rejects(verifyIdToken(bad, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.AUDIENCE_MISMATCH);
    return true;
  });

  const good = await signer.mint({ ...base(), aud: [CLIENT_ID, 'other'], azp: CLIENT_ID }, { expiresIn: '5m' });
  const { sub } = await verifyIdToken(good, { jwks, issuer: as.issuer, clientId: CLIENT_ID });
  assert.equal(sub, 'user-1');
});

test('at_hash binds the access token when present', async () => {
  const accessToken = 'the-access-token';
  const digest = createHash('sha256').update(accessToken, 'ascii').digest();
  const at_hash = base64urlEncode(digest.subarray(0, digest.length / 2));

  const good = await signer.mint({ ...base(), at_hash }, { expiresIn: '5m' });
  const ok = await verifyIdToken(good, { jwks, issuer: as.issuer, clientId: CLIENT_ID, accessToken });
  assert.equal(ok.sub, 'user-1');

  await assert.rejects(
    verifyIdToken(good, { jwks, issuer: as.issuer, clientId: CLIENT_ID, accessToken: 'wrong-token' }),
    err => {
      assert.equal(err.code, ErrorCode.ID_TOKEN_INVALID);
      assert.match(err.message, /at_hash/);
      return true;
    },
  );
});

test('azp, when present, must equal the client id even for a single audience', async () => {
  const bad = await signer.mint({ ...base(), azp: 'other' }, { expiresIn: '5m' });
  await assert.rejects(verifyIdToken(bad, { jwks, issuer: as.issuer, clientId: CLIENT_ID }), err => {
    assert.equal(err.code, ErrorCode.AUDIENCE_MISMATCH);
    return true;
  });
  const good = await signer.mint({ ...base(), azp: CLIENT_ID }, { expiresIn: '5m' });
  assert.equal((await verifyIdToken(good, { jwks, issuer: as.issuer, clientId: CLIENT_ID })).sub, 'user-1');
});

test('requireAtHash: a token without at_hash is refused when an access token exists', async () => {
  const idToken = await signer.mint(base(), { expiresIn: '5m' });
  const opts = { jwks, issuer: as.issuer, clientId: CLIENT_ID, accessToken: 'at' };
  assert.equal((await verifyIdToken(idToken, opts)).sub, 'user-1'); // default: lenient
  await assert.rejects(verifyIdToken(idToken, { ...opts, requireAtHash: true }), err => {
    assert.equal(err.code, ErrorCode.ID_TOKEN_INVALID);
    assert.match(err.message, /at_hash/);
    return true;
  });
});

test('maxAge: an id_token issued longer ago than maxAge + tolerance is refused', async () => {
  const now = Math.floor(Date.now() / 1000);
  const idToken = await signer.mint({ ...base(), iat: now - 3600, exp: now + 300 });
  const opts = { jwks, issuer: as.issuer, clientId: CLIENT_ID };
  assert.equal((await verifyIdToken(idToken, opts)).sub, 'user-1'); // default: unbounded
  await assert.rejects(verifyIdToken(idToken, { ...opts, maxAge: '10m' }), err => {
    assert.equal(err.code, ErrorCode.ID_TOKEN_INVALID);
    return true;
  });
  assert.equal((await verifyIdToken(idToken, { ...opts, maxAge: '2h' })).sub, 'user-1');
});

// OIDC Core §2: `exp` and `iat` are REQUIRED in an id_token. Without `exp` a
// signed token would never expire for this client.
test('an id_token without exp → ID_TOKEN_INVALID', async () => {
  const idToken = await signer.mint(base());
  await assert.rejects(verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'nonce-1' }), {
    code: ErrorCode.ID_TOKEN_INVALID,
  });
});

test('an id_token without iat → ID_TOKEN_INVALID', async () => {
  const idToken = await signer.mint(base(), { expiresIn: '5m', noTimestamp: true });
  await assert.rejects(verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'nonce-1' }), {
    code: ErrorCode.ID_TOKEN_INVALID,
  });
});

// RFC 8725 §3.11: a token of another type (an RFC 9068 access token) must not
// pass as an id_token. Absent `typ` and `JWT` in any case are what OPs send.
test('an id_token typed as something other than JWT → ID_TOKEN_INVALID', async () => {
  for (const typ of ['at+jwt', 'logout+jwt', 'JOSE']) {
    const idToken = await signer.mint(base(), { expiresIn: '5m', typ });
    await assert.rejects(
      verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'nonce-1' }),
      { code: ErrorCode.ID_TOKEN_INVALID },
      typ,
    );
  }
});

test('an id_token typed JWT in any case, or not typed at all, is accepted', async () => {
  for (const header of [{ typ: 'JWT' }, { typ: 'jwt' }]) {
    const idToken = await signer.mint(base(), { expiresIn: '5m', header });
    const { sub } = await verifyIdToken(idToken, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'nonce-1' });
    assert.equal(sub, 'user-1');
  }
  // jwt.sign always writes a typ; jws signs the same claims without one
  const now = Math.floor(Date.now() / 1000);
  const untyped = await jwsSign({ ...base(), iat: now, exp: now + 300 }, signer.privateJwk, {
    alg: signer.alg,
    kid: signer.kid,
  });
  const { sub } = await verifyIdToken(untyped, { jwks, issuer: as.issuer, clientId: CLIENT_ID, nonce: 'nonce-1' });
  assert.equal(sub, 'user-1');
});
