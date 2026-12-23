import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { createHash, createSign, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { applyMetadata } from '../../src/registration/metadata.js';
import { buildAaguidIndex, COMPROMISED_STATUSES } from '../../src/mds.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { cborEncode, makeNoneResponse } from '../_helpers/webauthnFixture.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { HAS_OPENSSL, makeWorkDir } from '../_helpers/openssl.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);
const AAGUID = '00112233-4455-6677-8899-aabbccddeeff'; // what makeNoneResponse embeds

/**
 * @param {object} [extra]  registration.finish options
 * @param {{ pem: string, keyPem: string }} [packedLeaf]  re-sign the response as packed with this leaf
 */
async function register(extra = {}, packedLeaf) {
  const store = memoryIncrStore();
  const beginRes = await begin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: beginRes.options.challenge, origin: ORIGIN });
  let response = fixture.response;
  if (packedLeaf) {
    const sig = createSign('SHA256')
      .update(fixture.authDataBytes)
      .update(createHash('sha256').update(fixture.clientDataJSON).digest())
      .sign(packedLeaf.keyPem);
    const attStmt = new Map([
      ['alg', -7],
      ['sig', new Uint8Array(sig)],
      ['x5c', [new Uint8Array(new X509Certificate(packedLeaf.pem).raw)]],
    ]);
    const attestationObject = cborEncode(
      new Map([
        ['fmt', 'packed'],
        ['authData', fixture.authDataBytes],
        ['attStmt', attStmt],
      ]),
    );
    response = {
      ...response,
      response: { ...response.response, attestationObject: Buffer.from(attestationObject).toString('base64url') },
    };
  }
  return finish({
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

  test('attestationRootCertificates replace the caller anchors for that model', () => {
    const { anchors } = run(indexWith([], { attestationRootCertificates: [root, root2] }), ['caller-anchor']);
    assert.equal(anchors.length, 2);
    assert.deepEqual(Buffer.from(anchors[0]), Buffer.from('root-der-1'));
    assert.deepEqual(Buffer.from(anchors[1]), Buffer.from('root-der-2'));
  });

  test('the roots of one statement are decoded once and reused', () => {
    const metadata = indexWith([], { attestationRootCertificates: [root] });
    assert.strictEqual(run(metadata, undefined).anchors, run(metadata, ['caller-anchor']).anchors);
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

const WORK = makeWorkDir('passkey-metadata-tests');
const sh = cmd => execSync(cmd, { stdio: 'ignore' });

/** A CA (P-256, self-signed) that can issue packed attestation leaves. */
function mintCa(tag) {
  const key = join(WORK, `${tag}.key`);
  const pem = join(WORK, `${tag}.pem`);
  const cnf = join(WORK, `${tag}.cnf`);
  writeFileSync(
    cnf,
    `[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=Metadata Root ${tag}\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n`,
  );
  sh(`openssl ecparam -name P-256 -genkey -noout -out ${key}`);
  sh(`openssl req -x509 -new -key ${key} -sha256 -days 3650 -out ${pem} -config ${cnf}`);
  const text = readFileSync(pem, 'utf8');
  return { key, pem, text, base64: Buffer.from(new X509Certificate(text).raw).toString('base64') };
}

/** A packed attestation leaf issued by `ca`. */
function issuePackedLeaf(ca, tag) {
  const key = join(WORK, `${tag}.key`);
  const csr = join(WORK, `${tag}.csr`);
  const pem = join(WORK, `${tag}.pem`);
  const cnf = join(WORK, `${tag}.cnf`);
  writeFileSync(
    cnf,
    [
      '[req]',
      'prompt=no',
      'distinguished_name=dn',
      '[dn]',
      'C=US',
      'O=Passkey Test',
      'OU=Authenticator Attestation',
      'CN=Metadata Leaf',
      '[v3]',
      'basicConstraints=critical,CA:FALSE',
    ].join('\n'),
  );
  sh(`openssl ecparam -name P-256 -genkey -noout -out ${key}`);
  sh(`openssl req -new -key ${key} -out ${csr} -config ${cnf}`);
  sh(
    `openssl x509 -req -in ${csr} -CA ${ca.pem} -CAkey ${ca.key} -CAcreateserial -days 3650 -sha256 -out ${pem} -extfile ${cnf} -extensions v3`,
  );
  return { pem: readFileSync(pem, 'utf8'), keyPem: readFileSync(key, 'utf8') };
}

describe(
  'registration.finish({ metadata }) — attested registrations',
  { skip: !HAS_OPENSSL ? 'openssl not installed' : false },
  () => {
    const rootA = mintCa('root-a');
    const rootB = mintCa('root-b');
    const leafA = issuePackedLeaf(rootA, 'leaf-a');
    const leafB = issuePackedLeaf(rootB, 'leaf-b');
    const listed = indexWith([{ status: 'FIDO_CERTIFIED_L1', effectiveDate: '2024-01-01' }], {
      attestationRootCertificates: [rootB.base64],
    });

    test('metadata alone accepts a packed chain to the model roots, verified', async () => {
      const res = await register({ metadata: listed }, leafB);
      assert.equal(res.attestation.format, 'packed');
      assert.equal(res.attestation.trustPath, 'trust-anchor');
      assert.equal(res.attestation.verified, true);
      assert.deepEqual(res.attestation.metadata, { name: 'Key', status: 'FIDO_CERTIFIED_L1' });
    });

    test('a chain that reaches only a caller anchor is refused when the model has its own roots', async () => {
      await assert.rejects(
        register({ metadata: listed, trustAnchors: { packed: [rootA.text] } }, leafA),
        code(ErrorCode.ATTESTATION_INVALID),
      );
    });

    test('caller anchors still apply to a model whose statement lists no roots', async () => {
      const res = await register(
        {
          metadata: indexWith([{ status: 'FIDO_CERTIFIED', effectiveDate: '2024-01-01' }]),
          trustAnchors: { packed: [rootA.text] },
        },
        leafA,
      );
      assert.equal(res.attestation.verified, true);
    });

    test('requireMetadata needs a chain to a trust anchor: fmt none with a listed AAGUID is refused', async () => {
      await assert.rejects(
        register({ metadata: listed, requireMetadata: true }),
        code(ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING),
      );
      const res = await register({ metadata: listed, requireMetadata: true }, leafB);
      assert.equal(res.attestation.verified, true);
    });

    test('an explicit allowedAttestationFormats still wins over metadata', async () => {
      await assert.rejects(
        register({ metadata: listed, allowedAttestationFormats: ['none'] }, leafB),
        code(ErrorCode.UNSUPPORTED_ATTESTATION_FORMAT),
      );
    });
  },
);

describe('registration.finish({ metadata }) — result and AAGUID case', () => {
  test('attestation.metadata names the model and its current status', async () => {
    const res = await register({
      metadata: indexWith([
        { status: 'FIDO_CERTIFIED', effectiveDate: '2023-01-01' },
        { status: 'FIDO_CERTIFIED_L2', effectiveDate: '2024-01-01' },
      ]),
    });
    assert.deepEqual(res.attestation.metadata, { name: 'Key', status: 'FIDO_CERTIFIED_L2' });
  });

  test('an unlisted model has no attestation.metadata', async () => {
    const res = await register({ metadata: buildAaguidIndex({ entries: [] }) });
    assert.equal(res.attestation.metadata, undefined);
  });

  test('an upper-case AAGUID in the blob is found by the lower-case lookup', async () => {
    const upper = AAGUID.toUpperCase();
    const metadata = buildAaguidIndex({
      entries: [
        {
          aaguid: upper,
          metadataStatement: { aaguid: upper, description: 'Key' },
          statusReports: [{ status: 'REVOKED', effectiveDate: '2024-01-01' }],
        },
      ],
    });
    assert.ok(metadata[AAGUID]);
    await assert.rejects(register({ metadata }), code(ErrorCode.MDS_STATUS_REJECTED));
  });
});
