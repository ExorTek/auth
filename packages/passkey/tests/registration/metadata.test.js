import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { applyMetadata } from '../../src/registration/metadata.js';
import { buildAaguidIndex, COMPROMISED_STATUSES } from '../../src/mds.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeNoneResponse } from '../_helpers/webauthnFixture.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);
const AAGUID = '00112233-4455-6677-8899-aabbccddeeff'; // what makeNoneResponse embeds

function memoryIncrStore() {
  const map = new Map();
  return {
    async incr(key, ttlMs) {
      const entry = map.get(key);
      if (!entry || entry.expiresAt <= Date.now()) {
        const fresh = { count: 1, expiresAt: Date.now() + ttlMs };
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

async function register(extra = {}) {
  const store = memoryIncrStore();
  const beginRes = await begin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: beginRes.options.challenge, origin: ORIGIN });
  return finish({
    response: fixture.response,
    challengeToken: beginRes.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
    expectedUserId: 'u_1',
    ...extra,
  });
}

const indexWith = (reports, statement = {}) =>
  buildAaguidIndex({
    entries: [
      {
        aaguid: AAGUID,
        metadataStatement: { aaguid: AAGUID, description: 'Key', ...statement },
        statusReports: reports,
      },
    ],
  });
const code = c => err => err instanceof PasskeyError && err.code === c;

describe('registration.finish({ metadata }) — status', () => {
  test('without metadata nothing changes', async () => {
    assert.equal((await register()).aaguid, AAGUID);
  });

  test('a clean model is accepted', async () => {
    const res = await register({ metadata: indexWith([{ status: 'FIDO_CERTIFIED_L1', effectiveDate: '2024-01-01' }]) });
    assert.equal(res.aaguid, AAGUID);
  });

  test('every compromise status rejects the registration', async () => {
    for (const status of COMPROMISED_STATUSES) {
      await assert.rejects(
        register({ metadata: indexWith([{ status, effectiveDate: '2024-01-01' }]) }),
        code(ErrorCode.MDS_STATUS_REJECTED),
        status,
      );
    }
  });

  test('a compromise anywhere in the history rejects, even if a later report is clean', async () => {
    const metadata = indexWith([
      { status: 'REVOKED', effectiveDate: '2023-01-01' },
      { status: 'FIDO_CERTIFIED', effectiveDate: '2025-01-01' },
    ]);
    await assert.rejects(register({ metadata }), code(ErrorCode.MDS_STATUS_REJECTED));
  });

  test('rejectStatuses replaces the default set', async () => {
    const metadata = indexWith([{ status: 'NOT_FIDO_CERTIFIED', effectiveDate: '2024-01-01' }]);
    assert.ok(await register({ metadata }), 'not certified is fine by default');
    await assert.rejects(
      register({ metadata, rejectStatuses: ['NOT_FIDO_CERTIFIED'] }),
      code(ErrorCode.MDS_STATUS_REJECTED),
    );
  });

  test('an AAGUID missing from the metadata is accepted unless requireMetadata', async () => {
    const other = buildAaguidIndex({
      entries: [
        {
          aaguid: 'ffffffff-ffff-ffff-ffff-ffffffffffff',
          metadataStatement: { aaguid: 'ffffffff-ffff-ffff-ffff-ffffffffffff' },
        },
      ],
    });
    assert.ok(await register({ metadata: other }));
    await assert.rejects(register({ metadata: other, requireMetadata: true }), code(ErrorCode.MDS_METADATA_MISSING));
  });

  test('bad option types are INVALID_ARGUMENT', async () => {
    for (const bad of [
      { metadata: 'x' },
      { metadata: {}, rejectStatuses: 'REVOKED' },
      { metadata: {}, requireMetadata: 'yes' },
    ]) {
      await assert.rejects(register(bad), code(ErrorCode.INVALID_ARGUMENT));
    }
  });
});

describe('applyMetadata — trust anchors from the statement', () => {
  const root = Buffer.from('root-der-1').toString('base64');
  const root2 = Buffer.from('root-der-2').toString('base64');
  const run = (metadata, trustAnchors) =>
    applyMetadata({
      metadata,
      aaguid: AAGUID,
      trustAnchors,
      rejectStatuses: COMPROMISED_STATUSES,
      requireMetadata: false,
    });

  test('attestationRootCertificates are added to the caller anchors', () => {
    const { anchors } = run(indexWith([], { attestationRootCertificates: [root, root2] }), ['caller-anchor']);
    assert.equal(anchors.length, 3);
    assert.equal(anchors[0], 'caller-anchor');
    assert.deepEqual(Buffer.from(anchors[1]), Buffer.from('root-der-1'));
  });

  test('they stand alone when the caller supplied none', () => {
    assert.equal(run(indexWith([], { attestationRootCertificates: [root] }), undefined).anchors.length, 1);
  });

  test('no roots in the statement leaves the caller anchors untouched', () => {
    assert.deepEqual(run(indexWith([], {}), ['a']).anchors, ['a']);
    assert.equal(run(indexWith([], {}), undefined).anchors, undefined);
  });

  test('a malformed root is MDS_BLOB_INVALID', () => {
    assert.throws(
      () => run(indexWith([], { attestationRootCertificates: [42] }), undefined),
      code(ErrorCode.MDS_BLOB_INVALID),
    );
  });
});
