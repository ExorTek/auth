import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createPrivateKey, createSign, sign, X509Certificate } from 'node:crypto';
import * as base64url from '../../src/internal/base64url.js';
import { verifyMdsBlob, buildAaguidIndex } from '../../src/mds.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { HAS_OPENSSL, makeWorkDir } from '../_helpers/openssl.js';

const OPENSSL = 'openssl';
const WORK = makeWorkDir('passkey-mds-tests');

/**
 * Mint a self-signed RSA cert for signing MDS blobs. Because we
 * anchor to it in the test, both roles collapse into one cert.
 */
function mintMdsSigner() {
  const keyPath = join(WORK, 'mds.key');
  const certPath = join(WORK, 'mds.pem');
  execSync(`${OPENSSL} genrsa -out ${keyPath} 2048`, { stdio: 'ignore' });
  execSync(
    `${OPENSSL} req -x509 -new -key ${keyPath} -sha256 -days 3650 -out ${certPath} -subj "/CN=mds.fidoalliance.org"`,
    { stdio: 'ignore' },
  );
  const cert = new X509Certificate(readFileSync(certPath, 'utf8'));
  return { pem: readFileSync(certPath, 'utf8'), der: cert.raw, keyPem: readFileSync(keyPath, 'utf8') };
}

/** Self-signed P-256 counterpart of `mintMdsSigner`, for ES256 blobs. */
function mintEcMdsSigner() {
  const keyPath = join(WORK, 'mds-ec.key');
  const certPath = join(WORK, 'mds-ec.pem');
  execSync(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${keyPath}`, { stdio: 'ignore' });
  execSync(
    `${OPENSSL} req -x509 -new -key ${keyPath} -sha256 -days 3650 -out ${certPath} -subj "/CN=mds.fidoalliance.org"`,
    { stdio: 'ignore' },
  );
  const cert = new X509Certificate(readFileSync(certPath, 'utf8'));
  return { pem: readFileSync(certPath, 'utf8'), der: cert.raw, keyPem: readFileSync(keyPath, 'utf8') };
}

function signEs256Blob(signer, payload, dsaEncoding) {
  const header = { alg: 'ES256', typ: 'JWT', x5c: [Buffer.from(signer.der).toString('base64')] };
  const signed = `${encodeJsonB64u(header)}.${encodeJsonB64u(payload)}`;
  const sig = sign('sha256', Buffer.from(signed), { key: createPrivateKey(signer.keyPem), dsaEncoding });
  return { jws: `${signed}.${base64url.encode(new Uint8Array(sig))}`, sig };
}

function encodeJsonB64u(obj) {
  return base64url.encode(new TextEncoder().encode(JSON.stringify(obj)));
}

function signBlob(signer, header, payload) {
  const headerB64 = encodeJsonB64u(header);
  const payloadB64 = encodeJsonB64u(payload);
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const sig = createSign('RSA-SHA256').update(signingInput).sign(createPrivateKey(signer.keyPem));
  return `${headerB64}.${payloadB64}.${base64url.encode(new Uint8Array(sig))}`;
}

describe('mds — verifyMdsBlob', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  test('verifies a well-formed MDS3 blob', () => {
    const signer = mintMdsSigner();
    const payload = {
      legalHeader: 'test',
      no: 42,
      nextUpdate: '2126-01-01',
      entries: [
        {
          aaguid: 'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4',
          metadataStatement: {
            aaguid: 'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4',
            description: 'Test Authenticator',
          },
        },
      ],
    };
    const header = { alg: 'RS256', typ: 'JWT', x5c: [Buffer.from(signer.der).toString('base64')] };
    const jws = signBlob(signer, header, payload);

    const out = verifyMdsBlob(jws, { rootAnchors: [signer.pem] });
    assert.equal(out.payload.no, 42);
    assert.equal(out.payload.entries.length, 1);
    assert.equal(out.certChain.length, 1);
  });

  test('verifies an ES256 blob signed as raw R||S (RFC 7518 §3.4)', () => {
    const signer = mintEcMdsSigner();
    const { jws, sig } = signEs256Blob(signer, { no: 7, nextUpdate: '2126-01-01', entries: [] }, 'ieee-p1363');
    assert.equal(sig.length, 64);

    const out = verifyMdsBlob(jws, { rootAnchors: [signer.pem] });
    assert.equal(out.payload.no, 7);
  });

  test('rejects an ES256 blob with a DER-encoded signature', () => {
    const signer = mintEcMdsSigner();
    const { jws } = signEs256Blob(signer, { no: 7, nextUpdate: '2126-01-01', entries: [] }, 'der');
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [signer.pem] }),
      err => err instanceof PasskeyError && err.code === ErrorCode.MDS_BLOB_INVALID,
    );
  });

  test('rejects a tampered signature', () => {
    const signer = mintMdsSigner();
    const header = { alg: 'RS256', x5c: [Buffer.from(signer.der).toString('base64')] };
    const payload = { no: 1, nextUpdate: '2126-01-01', entries: [] };
    let jws = signBlob(signer, header, payload);
    // Deterministically corrupt a byte deep inside the signature
    // segment. Swapping "the last character" was flaky because the
    // final base64url char often decodes to trailing bits that RSA
    // ignores, so verify still succeeded ~1 in 3 runs.
    const lastDot = jws.lastIndexOf('.');
    assert.ok(lastDot >= 0 && lastDot < jws.length - 8, 'signature segment too short to tamper');
    const chars = [...jws];
    const tamperIdx = lastDot + 4;
    chars[tamperIdx] = chars[tamperIdx] === 'A' ? '_' : 'A';
    jws = chars.join('');
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [signer.pem] }),
      err => err instanceof PasskeyError && err.code === ErrorCode.MDS_BLOB_INVALID,
    );
  });

  test('rejects when rootAnchors does not cover the leaf', () => {
    const signer = mintMdsSigner();
    const other = mintMdsSigner();
    const header = { alg: 'RS256', x5c: [Buffer.from(signer.der).toString('base64')] };
    const payload = { no: 1, nextUpdate: '2126-01-01', entries: [] };
    const jws = signBlob(signer, header, payload);
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [other.pem] }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });

  test('the signature is checked before the payload is decoded', () => {
    const signer = mintMdsSigner();
    const header = { alg: 'RS256', x5c: [Buffer.from(signer.der).toString('base64')] };
    const headerB64 = encodeJsonB64u(header);
    const notJson = base64url.encode(new TextEncoder().encode('{"no": 1, "entries": [')); // truncated JSON
    const signingInput = new TextEncoder().encode(`${headerB64}.${notJson}`);
    const signature = createSign('RSA-SHA256').update(signingInput).sign(createPrivateKey(signer.keyPem));
    const signed = `${headerB64}.${notJson}.${base64url.encode(new Uint8Array(signature))}`;
    const forged = `${headerB64}.${notJson}.${base64url.encode(new Uint8Array(signature.length))}`;
    const invalid = pattern => err =>
      err instanceof PasskeyError && err.code === ErrorCode.MDS_BLOB_INVALID && pattern.test(err.message);

    // A bad signature over an undecodable payload is a signature failure.
    assert.throws(() => verifyMdsBlob(forged, { rootAnchors: [signer.pem] }), invalid(/signature/));
    // A good one gets as far as the payload.
    assert.throws(() => verifyMdsBlob(signed, { rootAnchors: [signer.pem] }), invalid(/payload is not valid JSON/));
  });

  test('rejects header.alg outside RS256/ES256', () => {
    const signer = mintMdsSigner();
    const header = { alg: 'HS256', x5c: [Buffer.from(signer.der).toString('base64')] };
    const payload = { no: 1, nextUpdate: '2126-01-01', entries: [] };
    const jws = signBlob(signer, header, payload);
    assert.throws(() => verifyMdsBlob(jws, { rootAnchors: [signer.pem] }), /alg must be RS256 or ES256/);
  });

  test('rejects missing rootAnchors', () => {
    assert.throws(() => verifyMdsBlob('a.b.c', {}), /rootAnchors/);
  });

  test('rejects malformed JWS', () => {
    assert.throws(() => verifyMdsBlob('not-a-jws', { rootAnchors: ['x'] }), /three segments/);
  });
});

describe('mds — buildAaguidIndex', () => {
  test('produces { aaguid: { name, statement } } map', () => {
    const idx = buildAaguidIndex({
      entries: [
        {
          aaguid: 'a-1',
          metadataStatement: { aaguid: 'a-1', description: 'Alpha' },
        },
        {
          aaguid: 'a-2',
          metadataStatement: { aaguid: 'a-2', description: 'Beta' },
        },
      ],
    });
    assert.equal(idx['a-1'].name, 'Alpha');
    assert.equal(idx['a-2'].name, 'Beta');
    assert.ok(idx['a-1'].statement);
  });

  test('skips entries without metadataStatement', () => {
    const idx = buildAaguidIndex({
      entries: [{ aaguid: 'x' }, { metadataStatement: { aaguid: 'y', description: 'Y' } }],
    });
    assert.equal(Object.keys(idx).length, 1);
    assert.ok(idx.y);
  });

  test('rejects malformed payload', () => {
    assert.throws(() => buildAaguidIndex(null), /entries/);
    assert.throws(() => buildAaguidIndex({}), /entries/);
  });
});

describe('mds — buildAaguidIndex keeps status reports', () => {
  test('exposes statusReports and the latest status', async () => {
    const { buildAaguidIndex } = await import('../../src/mds.js');
    const index = buildAaguidIndex({
      entries: [
        {
          aaguid: 'aa-1',
          metadataStatement: { aaguid: 'aa-1', description: 'Key' },
          statusReports: [{ status: 'FIDO_CERTIFIED' }, { status: 'REVOKED' }],
        },
      ],
    });
    assert.equal(index['aa-1'].status, 'REVOKED');
    assert.equal(index['aa-1'].statusReports.length, 2);
  });
});

describe('mds — freshness and rollback', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  const DAY = 86_400_000;
  // YYYY-MM-DD, `offset` days from today (UTC).
  const day = offset => new Date(Date.now() + offset * DAY).toISOString().slice(0, 10);
  function blob({ no = 10, nextUpdate = day(-10) } = {}) {
    const signer = mintMdsSigner();
    const header = { alg: 'RS256', x5c: [Buffer.from(signer.der).toString('base64')] };
    return { signer, jws: signBlob(signer, header, { no, nextUpdate, entries: [] }) };
  }
  const code = c => err => err instanceof PasskeyError && err.code === c;

  test('a stale blob verifies by default but is refused with requireFresh', () => {
    const { signer, jws } = blob({ nextUpdate: day(-10) });
    assert.equal(verifyMdsBlob(jws, { rootAnchors: [signer.pem] }).payload.no, 10);
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [signer.pem], requireFresh: true }),
      code(ErrorCode.MDS_BLOB_STALE),
    );
  });

  test('the whole nextUpdate day counts as fresh, and a grace period extends it', () => {
    const base = { requireFresh: true };
    const today = blob({ nextUpdate: day(0) });
    assert.ok(
      verifyMdsBlob(today.jws, { ...base, rootAnchors: [today.signer.pem] }),
      'nextUpdate today is still fresh',
    );
    const old = blob({ nextUpdate: day(-2) });
    assert.throws(
      () => verifyMdsBlob(old.jws, { ...base, rootAnchors: [old.signer.pem] }),
      code(ErrorCode.MDS_BLOB_STALE),
    );
    assert.ok(verifyMdsBlob(old.jws, { ...base, rootAnchors: [old.signer.pem], graceMs: 3 * DAY }));
  });

  test('requireFresh with a malformed nextUpdate is MDS_BLOB_INVALID', () => {
    const { signer, jws } = blob({ nextUpdate: 'soon' });
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [signer.pem], requireFresh: true }),
      code(ErrorCode.MDS_BLOB_INVALID),
    );
  });

  test('minNo refuses a replayed older blob', () => {
    const { signer, jws } = blob({ no: 41, nextUpdate: day(30) });
    assert.throws(() => verifyMdsBlob(jws, { rootAnchors: [signer.pem], minNo: 42 }), code(ErrorCode.MDS_BLOB_STALE));
    assert.ok(verifyMdsBlob(jws, { rootAnchors: [signer.pem], minNo: 41 }));
  });

  test('bad option types are INVALID_ARGUMENT', () => {
    const { signer, jws } = blob();
    for (const bad of [{ minNo: '5' }, { graceMs: -1 }, { requireFresh: 'yes' }]) {
      assert.throws(() => verifyMdsBlob(jws, { rootAnchors: [signer.pem], ...bad }), code(ErrorCode.INVALID_ARGUMENT));
    }
  });
});

describe('mds — status from the latest report, and compromise flag', () => {
  const entry = statusReports => ({
    aaguid: 'aa-1',
    metadataStatement: { aaguid: 'aa-1', description: 'Key' },
    statusReports,
  });

  test('the report with the latest effectiveDate decides, regardless of array order', async () => {
    const { buildAaguidIndex } = await import('../../src/mds.js');
    const index = buildAaguidIndex({
      entries: [
        entry([
          { status: 'REVOKED', effectiveDate: '2025-06-01' },
          { status: 'FIDO_CERTIFIED_L1', effectiveDate: '2023-01-01' },
          { status: 'FIDO_CERTIFIED_L2', effectiveDate: '2024-03-01' },
        ]),
      ],
    });
    assert.equal(index['aa-1'].status, 'REVOKED');
  });

  test('without dates the last report still wins (MDS lists oldest first)', async () => {
    const { buildAaguidIndex } = await import('../../src/mds.js');
    const index = buildAaguidIndex({
      entries: [entry([{ status: 'NOT_FIDO_CERTIFIED' }, { status: 'FIDO_CERTIFIED' }])],
    });
    assert.equal(index['aa-1'].status, 'FIDO_CERTIFIED');
  });

  test('compromised is true when ANY report is a compromise status', async () => {
    const { buildAaguidIndex } = await import('../../src/mds.js');
    for (const status of [
      'REVOKED',
      'ATTESTATION_KEY_COMPROMISE',
      'USER_VERIFICATION_BYPASS',
      'USER_KEY_REMOTE_COMPROMISE',
      'USER_KEY_PHYSICAL_COMPROMISE',
    ]) {
      const index = buildAaguidIndex({
        entries: [
          entry([
            { status, effectiveDate: '2024-01-01' },
            { status: 'FIDO_CERTIFIED', effectiveDate: '2025-01-01' },
          ]),
        ],
      });
      assert.equal(index['aa-1'].compromised, true, status);
    }
    const clean = buildAaguidIndex({
      entries: [entry([{ status: 'FIDO_CERTIFIED_L1', effectiveDate: '2024-01-01' }])],
    });
    assert.equal(clean['aa-1'].compromised, false);
    assert.equal(buildAaguidIndex({ entries: [entry([])] })['aa-1'].compromised, false);
  });
});

describe('verifyMdsBlob — header.x5c element shapes', () => {
  test('an x5c element {"length": N} is refused before any allocation', () => {
    const b64u = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const blob = `${b64u({ alg: 'RS256', x5c: [{ length: 1e8 }] })}.${b64u({ no: 1 })}.AA`;
    const start = performance.now();
    assert.throws(
      () => verifyMdsBlob(blob, { rootAnchors: ['unused'] }),
      err => err.code === ErrorCode.MDS_BLOB_INVALID && /header\.x5c\[0\] must be a base64 string/.test(err.message),
    );
    assert.ok(performance.now() - start < 20);
  });
});

describe('verifyMdsBlob — signer name', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  const sh = cmd => execSync(cmd, { stdio: 'ignore' });
  const caKey = join(WORK, 'name-ca.key');
  const caPem = join(WORK, 'name-ca.pem');
  writeFileSync(
    join(WORK, 'name-ca.cnf'),
    '[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=MDS Test Root\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n',
  );
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${caKey}`);
  sh(`${OPENSSL} req -x509 -new -key ${caKey} -sha256 -days 3650 -out ${caPem} -config ${join(WORK, 'name-ca.cnf')}`);
  const root = readFileSync(caPem, 'utf8');

  /** A P-256 leaf issued by the test root. */
  function issueSigner(tag, cn, san) {
    const key = join(WORK, `${tag}.key`);
    const csr = join(WORK, `${tag}.csr`);
    const pem = join(WORK, `${tag}.pem`);
    const cnf = join(WORK, `${tag}.cnf`);
    writeFileSync(
      cnf,
      ['[req]', 'prompt=no', 'distinguished_name=dn', '[dn]', `CN=${cn}`, '[v3]', 'basicConstraints=CA:FALSE']
        .concat(san ? [`subjectAltName=${san}`] : [])
        .join('\n'),
    );
    sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${key}`);
    sh(`${OPENSSL} req -new -key ${key} -out ${csr} -config ${cnf}`);
    sh(
      `${OPENSSL} x509 -req -in ${csr} -CA ${caPem} -CAkey ${caKey} -CAcreateserial -days 3650 -sha256 -out ${pem} -extfile ${cnf} -extensions v3`,
    );
    const cert = new X509Certificate(readFileSync(pem, 'utf8'));
    return { der: cert.raw, keyPem: readFileSync(key, 'utf8') };
  }
  const payload = { no: 3, nextUpdate: '2126-01-01', entries: [] };
  const invalid = err => err instanceof PasskeyError && err.code === ErrorCode.MDS_BLOB_INVALID;

  test('a blob signed by another certificate under the same root is refused', () => {
    const { jws } = signEs256Blob(issueSigner('unrelated', 'www.unrelated-customer.test'), payload, 'ieee-p1363');
    assert.throws(
      () => verifyMdsBlob(jws, { rootAnchors: [root] }),
      err => invalid(err) && /mds\.fidoalliance\.org/.test(err.message),
    );
    assert.equal(verifyMdsBlob(jws, { rootAnchors: [root], signerName: false }).payload.no, 3);
  });

  test('the default name matches the subject CN or a SAN dNSName', () => {
    const byCn = signEs256Blob(issueSigner('by-cn', 'mds.fidoalliance.org'), payload, 'ieee-p1363');
    assert.equal(verifyMdsBlob(byCn.jws, { rootAnchors: [root] }).payload.no, 3);
    const bySan = signEs256Blob(
      issueSigner('by-san', 'FIDO Metadata', 'DNS:other.example, DNS:mds.fidoalliance.org'),
      payload,
      'ieee-p1363',
    );
    assert.equal(verifyMdsBlob(bySan.jws, { rootAnchors: [root] }).payload.no, 3);
  });

  test('a string signerName names a private MDS', () => {
    const { jws } = signEs256Blob(issueSigner('private', 'mds.example.test'), payload, 'ieee-p1363');
    assert.equal(verifyMdsBlob(jws, { rootAnchors: [root], signerName: 'mds.example.test' }).payload.no, 3);
    assert.throws(() => verifyMdsBlob(jws, { rootAnchors: [root] }), invalid);
  });

  test('a name only inside another attribute does not match', () => {
    const { jws } = signEs256Blob(issueSigner('substring', 'mds.fidoalliance.org.evil.test'), payload, 'ieee-p1363');
    assert.throws(() => verifyMdsBlob(jws, { rootAnchors: [root] }), invalid);
  });

  test('signerName must be a non-empty string or false', () => {
    const { jws } = signEs256Blob(issueSigner('arg', 'mds.fidoalliance.org'), payload, 'ieee-p1363');
    for (const signerName of [true, '', 42]) {
      assert.throws(
        () => verifyMdsBlob(jws, { rootAnchors: [root], signerName }),
        err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  });
});
