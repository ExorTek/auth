import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { importCoseKey } from '../../src/cose/key.js';
import { generateKeyPairSync } from 'node:crypto';
import { makeNoneResponse, makeAssertionResponse } from '../_helpers/webauthnFixture.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);

function memoryIncrStore() {
  const map = new Map();
  return {
    async incr(key, ttlMs) {
      const now = Date.now();
      const entry = map.get(key);
      if (!entry || entry.expiresAt <= now) {
        const fresh = { count: 1, expiresAt: now + ttlMs };
        map.set(key, fresh);
        return { count: 1, expiresAt: fresh.expiresAt };
      }
      entry.count += 1;
      return { count: entry.count, expiresAt: entry.expiresAt };
    },
    async get(key) {
      return map.get(key) ?? null;
    },
    async delete(key) {
      map.delete(key);
    },
  };
}

async function register(store) {
  const beginRes = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({
    rpId: RP_ID,
    challengeBase64Url: beginRes.options.challenge,
    origin: ORIGIN,
  });
  const finishRes = await regFinish({
    response: fixture.response,
    challengeToken: beginRes.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
    expectedUserId: 'u_1',
  });
  return { credential: finishRes.credential, privateKey: fixture.privateKey };
}

describe('authentication.begin', () => {
  test('returns options + challengeToken with rpId echoed', async () => {
    const store = memoryIncrStore();
    const out = await authBegin({
      rpId: RP_ID,
      challengeSecret: SECRET,
      challengeStore: store,
    });
    assert.equal(out.options.rpId, RP_ID);
    assert.equal(typeof out.options.challenge, 'string');
    assert.equal(typeof out.challengeToken, 'string');
  });

  test('conditional mediation surfaces on options', async () => {
    const store = memoryIncrStore();
    const out = await authBegin({
      rpId: RP_ID,
      challengeSecret: SECRET,
      challengeStore: store,
      conditional: true,
    });
    assert.equal(out.options.mediation, 'conditional');
  });

  test('array rpId — first is primary in options', async () => {
    const store = memoryIncrStore();
    const out = await authBegin({
      rpId: [RP_ID, 'example.co.uk'],
      challengeSecret: SECRET,
      challengeStore: store,
    });
    assert.equal(out.options.rpId, RP_ID);
  });
});

describe('authentication.finish', () => {
  test('happy path round-trip', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });

    const res = await authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential,
    });

    assert.equal(res.verified, true);
    assert.equal(res.newCounter, 5);
    assert.equal(res.rpId, RP_ID);
  });

  test('rejects counter rollback', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    credential.counter = 10; // pretend we've seen a higher counter already

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5, // rewind
      credentialId: credential.idBytes,
    });

    await assert.rejects(
      () =>
        authFinish({
          response: assertion,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          credential,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.COUNTER_ROLLBACK,
    );
  });

  test('allows counter=0 with stored=0 (no-counter authenticators)', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    credential.counter = 0;

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 0,
      credentialId: credential.idBytes,
    });

    const res = await authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential,
    });
    assert.equal(res.newCounter, 0);
  });

  test('rejects tampered signature', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    // Flip a byte in signature.
    const sigBytes = Buffer.from(assertion.response.signature, 'base64url');
    sigBytes[5] ^= 0xff;
    assertion.response.signature = sigBytes.toString('base64url');

    await assert.rejects(
      () =>
        authFinish({
          response: assertion,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          credential,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.SIGNATURE_INVALID,
    );
  });

  test('crossOrigin=true rejected by default → CLIENT_DATA_INVALID', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
      crossOrigin: true,
    });

    await assert.rejects(
      () =>
        authFinish({
          response: assertion,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          credential,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.CLIENT_DATA_INVALID,
    );
  });

  test('requireBackupEligible rejects a non-syncable assertion', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);

    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
      flags: 0x05, // UP + UV, BE=0
    });

    await assert.rejects(
      () =>
        authFinish({
          response: assertion,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          credential,
          requireBackupEligible: true,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.BACKUP_ELIGIBLE_REQUIRED,
    );
  });
});

describe('authentication.finish — credential shape branches', () => {
  test('accepts a credential exposing publicKeyCose (COSE Map)', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    // publicKeyCose is already on the fixture credential; strip the
    // KeyObject to force the COSE-import path.
    const coseOnly = {
      id: credential.id,
      publicKeyCose: credential.publicKeyCose,
      counter: credential.counter,
      idBytes: credential.idBytes,
    };
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    const res = await authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential: coseOnly,
    });
    assert.equal(res.verified, true);
  });

  test('rejects a credential exposing neither publicKey nor publicKeyCose', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    const bare = { counter: credential.counter, idBytes: credential.idBytes };
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    await assert.rejects(
      () =>
        authFinish({
          response: assertion,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          credential: bare,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('authentication.finish — credential / user binding', () => {
  async function ceremony({ userId } = {}) {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store, userId });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    const base = {
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
    };
    return { credential, base };
  }
  const mismatch = err => err instanceof PasskeyError && err.code === ErrorCode.CREDENTIAL_MISMATCH;

  test('requires the stored credential id and refuses a different credential', async () => {
    const { credential, base } = await ceremony();
    await assert.rejects(
      authFinish({ ...base, credential: { ...credential, id: undefined } }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(authFinish({ ...base, credential: { ...credential, id: 'AAAA' } }), mismatch);
  });

  test("an attacker's own passkey cannot complete the victim's ceremony", async () => {
    const { credential, base } = await ceremony({ userId: 'victim' });
    // The app looked up the credential by response.id (the attacker's) and
    // the user from the challenge (the victim).
    await assert.rejects(
      authFinish({ ...base, expectedUserId: 'victim', credential: { ...credential, userId: 'attacker' } }),
      mismatch,
    );
  });

  test('expectedUserId needs credential.userId', async () => {
    const { credential, base } = await ceremony({ userId: 'u1' });
    await assert.rejects(
      authFinish({ ...base, expectedUserId: 'u1', credential }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('authentication.finish credential key / algorithm agreement', () => {
  async function attempt(mutate) {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    const imported = importCoseKey(credential.publicKeyCose);
    const stored = mutate({
      publicKey: imported.publicKey,
      algorithm: imported.algorithm,
      idBytes: credential.idBytes,
    });
    return authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential: { id: credential.id, counter: 0, ...stored },
    });
  }

  test('a KeyObject with the right algorithm verifies', async () => {
    const res = await attempt(c => c);
    assert.equal(res.verified, true);
  });

  test('a KeyObject without an algorithm is INVALID_ARGUMENT', async () => {
    await assert.rejects(
      attempt(c => ({ ...c, algorithm: undefined })),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT && /algorithm/.test(err.message),
    );
  });

  test('an RSA algorithm on an EC key is UNSUPPORTED_ALGORITHM, not a raw crypto error', async () => {
    await assert.rejects(
      attempt(c => ({ ...c, algorithm: -257 })),
      err => err instanceof PasskeyError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });

  test('ES384 on a P-256 key is rejected', async () => {
    await assert.rejects(
      attempt(c => ({ ...c, algorithm: -35 })),
      err => err instanceof PasskeyError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });

  test('a private KeyObject is refused', async () => {
    await assert.rejects(
      attempt(c => ({ ...c, publicKey: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey })),
      PasskeyError,
    );
  });
});

describe('authentication.finish with a JSON-stored credential', () => {
  async function loginWith(pick, algorithmOverride) {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    // A database row: JSON in, JSON out — no Maps, no KeyObjects, no Uint8Arrays.
    const row = JSON.parse(JSON.stringify(pick(credential)));
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    return authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential: { id: credential.id, counter: 0, ...row, ...(algorithmOverride && { algorithm: algorithmOverride }) },
    });
  }

  test('registration returns publicKeyBytes and publicKeyBase64Url for the same COSE key', async () => {
    const { credential } = await register(memoryIncrStore());
    assert.ok(credential.publicKeyBytes instanceof Uint8Array);
    assert.equal(credential.publicKeyBase64Url, Buffer.from(credential.publicKeyBytes).toString('base64url'));
  });

  test('publicKeyBase64Url survives JSON and verifies', async () => {
    const res = await loginWith(c => ({ publicKeyBase64Url: c.publicKeyBase64Url, counter: c.counter }));
    assert.equal(res.verified, true);
  });

  test('publicKeyBytes (rebuilt from a JSON number array) verifies', async () => {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    const row = JSON.parse(JSON.stringify({ publicKeyBytes: [...credential.publicKeyBytes] }));
    const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
    const assertion = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
    });
    const res = await authFinish({
      response: assertion,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential: { id: credential.id, counter: 0, publicKeyBytes: new Uint8Array(row.publicKeyBytes) },
    });
    assert.equal(res.verified, true);
  });

  test('publicKeyJwk + algorithm survives JSON and verifies', async () => {
    const res = await loginWith(c => ({ publicKeyJwk: c.publicKeyJwk, algorithm: c.algorithm }));
    assert.equal(res.verified, true);
  });

  test('publicKeyJwk without an algorithm is INVALID_ARGUMENT', async () => {
    await assert.rejects(
      loginWith(c => ({ publicKeyJwk: c.publicKeyJwk })),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  test('publicKeyJwk with a mismatched algorithm is UNSUPPORTED_ALGORITHM', async () => {
    await assert.rejects(
      loginWith(c => ({ publicKeyJwk: c.publicKeyJwk, algorithm: -257 })),
      err => err instanceof PasskeyError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });

  test('corrupt stored bytes are PUBLIC_KEY_UNSUPPORTED, not a raw error', async () => {
    await assert.rejects(
      loginWith(() => ({ publicKeyBase64Url: 'AAAA' })),
      err => err instanceof PasskeyError && err.code === ErrorCode.PUBLIC_KEY_UNSUPPORTED,
    );
  });

  test('a stored algorithm that disagrees with the COSE key is UNSUPPORTED_ALGORITHM', async () => {
    await assert.rejects(
      loginWith(c => ({ publicKeyBase64Url: c.publicKeyBase64Url }), -257),
      err => err instanceof PasskeyError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });

  test('no key form at all is INVALID_ARGUMENT', async () => {
    await assert.rejects(
      loginWith(() => ({})),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('empty owner ids', () => {
  test('authentication.begin with userId "" is a PasskeyError', async () => {
    await assert.rejects(
      authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: memoryIncrStore(), userId: '' }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});
