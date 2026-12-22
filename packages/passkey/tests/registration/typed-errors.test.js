import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { base64url } from '@exortek/crypto/encode';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { begin as beginAuthentication } from '../../src/authentication/begin.js';
import { finish as finishAuthentication } from '../../src/authentication/finish.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { cborEncode, coseEs256, makeAuthData, makeClientDataJSON } from '../_helpers/webauthnFixture.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);

function memoryIncrStore() {
  const map = new Map();
  return {
    async incr(key) {
      const count = (map.get(key) ?? 0) + 1;
      map.set(key, count);
      return { count };
    },
  };
}

const beginParams = overrides => ({
  rp: { id: RP_ID, name: 'Example' },
  user: { id: 'u_1', name: 'a', displayName: 'A' },
  challengeSecret: SECRET,
  challengeStore: memoryIncrStore(),
  ...overrides,
});

const typed = code => err => {
  assert.ok(err instanceof PasskeyError, `got ${err?.constructor?.name}: ${err?.message}`);
  assert.equal(err.code, code);
  assert.ok(err.cause, 'keeps the original error as cause');
  return true;
};

/** A registration response around hand-picked `fmt` / `attStmt` / COSE key. */
function registrationResponse({ challenge, fmt, attStmt, coseKey }) {
  const credentialId = new Uint8Array([1, 2, 3, 4]);
  const authData = makeAuthData({ rpId: RP_ID, flags: 0x45, aaguid: new Uint8Array(16), credentialId, coseKey });
  const attestationObject = cborEncode(
    new Map([
      ['fmt', fmt],
      ['authData', authData],
      ['attStmt', attStmt],
    ]),
  );
  return {
    id: base64url.encode(credentialId),
    rawId: base64url.encode(credentialId),
    type: 'public-key',
    response: {
      clientDataJSON: base64url.encode(
        makeClientDataJSON({ type: 'webauthn.create', challengeBase64Url: challenge, origin: ORIGIN }),
      ),
      attestationObject: base64url.encode(attestationObject),
    },
  };
}

describe('only PasskeyError leaves the ceremonies', () => {
  test('a too-short challengeSecret at registration.begin', async () => {
    await assert.rejects(() => begin(beginParams({ challengeSecret: 'short' })), typed(ErrorCode.INVALID_ARGUMENT));
  });

  test('a malformed challengePrefix at authentication.begin', async () => {
    await assert.rejects(
      () =>
        beginAuthentication({
          rpId: RP_ID,
          challengeSecret: SECRET,
          challengeStore: memoryIncrStore(),
          challengePrefix: 'a.b',
        }),
      typed(ErrorCode.INVALID_ARGUMENT),
    );
  });

  test('a too-short challengeSecret at registration.finish', async () => {
    const { options, challengeToken } = await begin(beginParams());
    const zero = new Uint8Array(32);
    await assert.rejects(
      () =>
        finish({
          response: registrationResponse({
            challenge: options.challenge,
            fmt: 'none',
            attStmt: new Map(),
            coseKey: coseEs256(zero, zero),
          }),
          challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: 'short',
          challengeStore: memoryIncrStore(),
        }),
      typed(ErrorCode.INVALID_ARGUMENT),
    );
  });

  test('a credential key off the curve inside a verifier', async () => {
    const store = memoryIncrStore();
    const { options, challengeToken } = await begin(beginParams({ challengeStore: store }));
    const zero = new Uint8Array(32);
    await assert.rejects(
      () =>
        finish({
          response: registrationResponse({
            challenge: options.challenge,
            fmt: 'packed',
            attStmt: new Map([
              ['alg', -7],
              ['sig', new Uint8Array([1])],
            ]),
            coseKey: coseEs256(zero, zero),
          }),
          challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          allowedAttestationFormats: ['packed'],
        }),
      typed(ErrorCode.ATTESTATION_INVALID),
    );
  });

  test('a stored userHandle that is not base64url', async () => {
    await assert.rejects(
      () =>
        finishAuthentication({
          response: {
            id: 'AQID',
            rawId: 'AQID',
            type: 'public-key',
            response: { clientDataJSON: 'AA', authenticatorData: 'AA', signature: 'AA', userHandle: 'AA' },
          },
          challengeToken: 'x.y.z',
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: memoryIncrStore(),
          credential: { id: 'AQID', counter: 0, userHandle: '!!not base64url!!' },
        }),
      typed(ErrorCode.INVALID_ARGUMENT),
    );
  });
});
