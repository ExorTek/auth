import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/registration/begin.js';
import { finish, resolveAttestationOptions } from '../../src/registration/finish.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeNoneResponse, makePackedSelfResponse, cborEncode } from '../_helpers/webauthnFixture.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);

describe('registration.begin', () => {
  test('returns options + challengeToken', async () => {
    const store = memoryIncrStore();
    const out = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    assert.equal(out.options.rp.id, RP_ID);
    assert.equal(typeof out.options.challenge, 'string');
    assert.ok(out.options.pubKeyCredParams.length > 0);
    assert.ok(out.options.pubKeyCredParams.every(p => p.type === 'public-key'));
    assert.equal(typeof out.challengeToken, 'string');
  });

  test('rejects attestation=indirect (v13 spec-cleanup)', async () => {
    await assert.rejects(
      () =>
        begin({
          rp: { id: RP_ID, name: 'Example' },
          user: { id: 'u_1', name: 'a', displayName: 'A' },
          challengeSecret: SECRET,
          challengeStore: memoryIncrStore(),
          attestation: 'indirect',
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  test('validates hint values', async () => {
    await assert.rejects(
      () =>
        begin({
          rp: { id: RP_ID, name: 'Example' },
          user: { id: 'u_1', name: 'a', displayName: 'A' },
          challengeSecret: SECRET,
          challengeStore: memoryIncrStore(),
          hints: ['nope'],
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('registration.finish — fmt "none"', () => {
  test('happy path round-trip', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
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
    const res = await finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
    });
    assert.equal(res.attestation.format, 'none');
    assert.equal(res.attestation.verified, false);
    assert.equal(res.credential.algorithm, -7);
    assert.equal(res.rpId, RP_ID);
    assert.equal(res.aaguid, '00112233-4455-6677-8899-aabbccddeeff');
    assert.equal(res.deviceType, 'singleDevice');
  });

  test('rejects a wrong-origin response', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: 'https://evil.com',
    });
    await assert.rejects(
      () =>
        finish({
          response: fixture.response,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ORIGIN_MISMATCH,
    );
  });

  test('rejects wrong RP ID hash', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({
      rpId: 'other.com',
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    await assert.rejects(
      () =>
        finish({
          response: fixture.response,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.RP_ID_MISMATCH,
    );
  });

  test('rejects replayed challengeToken', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    await finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
    });
    // Second finish() with the same challenge token must reject.
    await assert.rejects(
      () =>
        finish({
          response: fixture.response,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          expectedUserId: 'u_1',
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.CHALLENGE_ALREADY_USED,
    );
  });
});

describe('registration.finish — flag policy propagates PasskeyError codes', () => {
  async function beginAndFinish({ fixtureFlags, finishOverrides = {} }) {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      flags: fixtureFlags,
    });
    return finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
      ...finishOverrides,
    });
  }

  test('UP=0 → USER_PRESENCE_REQUIRED', async () => {
    // AT=1 (0x40), UP=0 — attested credential data still present.
    await assert.rejects(
      () => beginAndFinish({ fixtureFlags: 0x40 }),
      err => err instanceof PasskeyError && err.code === ErrorCode.USER_PRESENCE_REQUIRED,
    );
  });

  test('UV=0 with requireUserVerification (default) → USER_VERIFICATION_REQUIRED', async () => {
    // AT=1 | UP=1 = 0x41 — UV bit cleared.
    await assert.rejects(
      () => beginAndFinish({ fixtureFlags: 0x41 }),
      err => err instanceof PasskeyError && err.code === ErrorCode.USER_VERIFICATION_REQUIRED,
    );
  });

  test('BE=0 with requireBackupEligible → BACKUP_ELIGIBLE_REQUIRED', async () => {
    // AT=1 | UP=1 | UV=1 = 0x45 — BE bit cleared.
    await assert.rejects(
      () => beginAndFinish({ fixtureFlags: 0x45, finishOverrides: { requireBackupEligible: true } }),
      err => err instanceof PasskeyError && err.code === ErrorCode.BACKUP_ELIGIBLE_REQUIRED,
    );
  });

  test('BS=0 with requireBackedUp → BACKED_UP_REQUIRED', async () => {
    // AT=1 | UP=1 | UV=1 | BE=1 = 0x4d — BS bit cleared.
    await assert.rejects(
      () => beginAndFinish({ fixtureFlags: 0x4d, finishOverrides: { requireBackedUp: true } }),
      err => err instanceof PasskeyError && err.code === ErrorCode.BACKED_UP_REQUIRED,
    );
  });
});

describe('registration.finish — crossOrigin policy', () => {
  async function runWith({ crossOrigin, allow, topOrigin, expectedTopOrigin }) {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
      crossOrigin,
      topOrigin,
    });
    return finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
      expectedTopOrigin,
      ...(allow === undefined ? {} : { allowCrossOriginCeremony: allow }),
    });
  }

  test('crossOrigin=true rejected by default → CLIENT_DATA_INVALID', async () => {
    await assert.rejects(
      () => runWith({ crossOrigin: true }),
      err => err instanceof PasskeyError && err.code === ErrorCode.CLIENT_DATA_INVALID,
    );
  });

  test('crossOrigin=true accepted when allowCrossOriginCeremony is on', async () => {
    const res = await runWith({
      crossOrigin: true,
      allow: true,
      topOrigin: 'https://partner.example.org',
      expectedTopOrigin: 'https://partner.example.org',
    });
    assert.equal(res.attestation.format, 'none');
  });

  test('crossOrigin=false accepted by default (baseline)', async () => {
    const res = await runWith({ crossOrigin: false });
    assert.equal(res.attestation.format, 'none');
  });
});

describe('registration.finish — resolveAttestationOptions', () => {
  test('returns {} when attestationOptions is missing', () => {
    assert.deepEqual(resolveAttestationOptions('packed', undefined), {});
    assert.deepEqual(resolveAttestationOptions('packed', {}), {});
  });

  test('exact key match wins', () => {
    const opts = { 'android-safetynet': { enforceCtsCheck: false } };
    assert.deepEqual(resolveAttestationOptions('android-safetynet', opts), { enforceCtsCheck: false });
  });

  test('hyphen-squashed key is accepted as a fallback', () => {
    const opts = { androidsafetynet: { enforceCtsCheck: false, timestampWindowMs: 999 } };
    assert.deepEqual(resolveAttestationOptions('android-safetynet', opts), {
      enforceCtsCheck: false,
      timestampWindowMs: 999,
    });
  });

  test('exact key beats squashed key when both are present', () => {
    const opts = {
      'android-safetynet': { enforceCtsCheck: true },
      androidsafetynet: { enforceCtsCheck: false },
    };
    assert.deepEqual(resolveAttestationOptions('android-safetynet', opts), { enforceCtsCheck: true });
  });
});

describe('registration.finish — fmt "packed" (self attestation)', () => {
  test('happy path round-trip', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makePackedSelfResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    const res = await finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
      allowedAttestationFormats: ['packed'],
    });
    assert.equal(res.attestation.format, 'packed');
    assert.equal(res.attestation.trustPath, 'self');
    assert.equal(res.attestation.verified, false);
  });

  test('is accepted with default options: a client may pass it through under attestation "none"', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makePackedSelfResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    const res = await finish({
      response: fixture.response,
      challengeToken: beginRes.challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      expectedUserId: 'u_1',
    });
    assert.equal(res.attestation.format, 'packed');
    assert.equal(res.attestation.trustPath, 'self');
    assert.equal(res.attestation.verified, false);
  });

  test('requireTrustAnchor still refuses self attestation', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makePackedSelfResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    await assert.rejects(
      finish({
        response: fixture.response,
        challengeToken: beginRes.challengeToken,
        expectedRpId: RP_ID,
        expectedOrigin: ORIGIN,
        challengeSecret: SECRET,
        challengeStore: store,
        expectedUserId: 'u_1',
        requireTrustAnchor: true,
      }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
    );
  });

  test('rejects packed self attestation with wrong signature', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makePackedSelfResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    // Corrupt the attestationObject bytes.
    const bytes = Buffer.from(fixture.response.response.attestationObject, 'base64url');
    bytes[bytes.length - 5] ^= 0xff;
    fixture.response.response.attestationObject = bytes.toString('base64url');

    await assert.rejects(
      () =>
        finish({
          response: fixture.response,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
          allowedAttestationFormats: ['packed'],
        }),
      err => err instanceof PasskeyError && err.code !== ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT,
    );
  });
});

describe('registration.finish — response.id / rawId integrity', () => {
  test('rejects when response.id does not equal response.rawId', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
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
    // Tamper: id and rawId must be the same base64url value.
    fixture.response.id = `${fixture.response.rawId}AA`;
    await assert.rejects(
      () =>
        finish({
          response: fixture.response,
          challengeToken: beginRes.challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('registration.finish — requireTrustAnchor admits anchored chains only', () => {
  test('none attestation is refused with requireTrustAnchor: true', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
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
    // The client picks the attestation format, so exempting `none` would
    // let anyone bypass the policy by simply not attesting.
    await assert.rejects(
      finish({
        response: fixture.response,
        challengeToken: beginRes.challengeToken,
        expectedRpId: RP_ID,
        expectedOrigin: ORIGIN,
        challengeSecret: SECRET,
        challengeStore: store,
        requireTrustAnchor: true,
      }),
      err => err.code === ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
    );
  });

  test('packed self-attestation (trustPath "self") is refused with requireTrustAnchor: true', async () => {
    const store = memoryIncrStore();
    const beginRes = await begin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makePackedSelfResponse({
      rpId: RP_ID,
      challengeBase64Url: beginRes.options.challenge,
      origin: ORIGIN,
    });
    // Self attestation is signed by the credential key itself — it says
    // nothing about the authenticator's make.
    await assert.rejects(
      finish({
        response: fixture.response,
        challengeToken: beginRes.challengeToken,
        expectedRpId: RP_ID,
        expectedOrigin: ORIGIN,
        challengeSecret: SECRET,
        challengeStore: store,
        requireTrustAnchor: true,
        allowedAttestationFormats: ['packed'],
      }),
      err => err.code === ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
    );
  });
});

describe('registration.finish — attestation input bounds', () => {
  // Re-wrap a valid "none" registration with another fmt / attStmt, so
  // the only thing under test is how finish treats that object.
  async function wrapped({ fmt, attStmt }) {
    const store = memoryIncrStore();
    const beginRes = await begin({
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
    const attestationObject = cborEncode(
      new Map([
        ['fmt', fmt],
        ['authData', fixture.authDataBytes],
        ['attStmt', attStmt],
      ]),
    );
    const response = {
      ...fixture.response,
      response: {
        ...fixture.response.response,
        attestationObject: Buffer.from(attestationObject).toString('base64url'),
      },
    };
    return (extra = {}) =>
      finish({
        response,
        challengeToken: beginRes.challengeToken,
        expectedRpId: RP_ID,
        expectedOrigin: ORIGIN,
        challengeSecret: SECRET,
        challengeStore: store,
        expectedUserId: 'u_1',
        ...extra,
      });
  }

  const code = c => err => err instanceof PasskeyError && err.code === c;

  test('refuses a chain-bearing fmt unless the caller allows it', async () => {
    const leaf = new Uint8Array(16);
    for (const [fmt, attStmt] of [
      ['packed', new Map([['x5c', [leaf]]])],
      ['tpm', new Map()],
      ['fido-u2f', new Map()],
      ['apple', new Map()],
      ['android-key', new Map()],
      ['android-safetynet', new Map()],
    ]) {
      const run = await wrapped({ fmt, attStmt });
      await assert.rejects(run(), code(ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT), fmt);
    }
  });

  test('packed without x5c (self attestation) passes the default gate', async () => {
    const run = await wrapped({ fmt: 'packed', attStmt: new Map() });
    // Past the format gate the packed verifier itself rejects the empty statement.
    await assert.rejects(run(), code(ErrorCode.ATTESTATION_INVALID));
  });

  test('allowedAttestationFormats opts a format in', async () => {
    const run = await wrapped({ fmt: 'packed', attStmt: new Map() });
    // Past the format gate the packed verifier itself rejects the empty statement.
    await assert.rejects(run({ allowedAttestationFormats: ['packed'] }), code(ErrorCode.ATTESTATION_INVALID));
  });

  test('configuring attestationOptions for a format also allows it', async () => {
    const run = await wrapped({ fmt: 'packed', attStmt: new Map() });
    await assert.rejects(run({ attestationOptions: { packed: {} } }), code(ErrorCode.ATTESTATION_INVALID));
  });

  test('rejects an attestationObject over maxAttestationObjectBytes', async () => {
    const run = await wrapped({ fmt: 'none', attStmt: new Map() });
    await assert.rejects(run({ maxAttestationObjectBytes: 64 }), code(ErrorCode.ATTESTATION_INVALID));
  });

  test('rejects more certificates than maxX5c', async () => {
    const x5c = Array.from({ length: 6 }, () => new Uint8Array(16));
    const run = await wrapped({ fmt: 'packed', attStmt: new Map([['x5c', x5c]]) });
    await assert.rejects(run({ allowedAttestationFormats: ['packed'] }), /x5c/);
  });

  test('rejects an oversized certificate before any parsing', async () => {
    const leaf = new Uint8Array(40_000).fill(0x80);
    const run = await wrapped({ fmt: 'apple', attStmt: new Map([['x5c', [leaf]]]) });
    const start = performance.now();
    await assert.rejects(run({ allowedAttestationFormats: ['apple'] }), code(ErrorCode.ATTESTATION_INVALID));
    assert.ok(performance.now() - start < 100);
  });
});
