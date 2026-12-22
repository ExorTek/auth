import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { verifyChain } from '../../src/x509/chain.js';
import { listExtensions, signatureAlgorithmOid } from '../../src/asn1/der.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

const HAS_OPENSSL = (() => {
  try {
    execSync('openssl version', { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();
// A fresh directory per run: a fixed path collides when two runs (or two
// worktrees) mint the same file names at once.
const WORK = HAS_OPENSSL ? mkdtempSync(join(tmpdir(), 'passkey-x509-hardening-')) : '';
after(() => {
  if (WORK) {
    rmSync(WORK, { recursive: true, force: true });
  }
});
const sh = cmd => execSync(cmd, { stdio: 'ignore' });
const DAY = 86_400_000;

/** A CA, plus a way to issue leaves from it. */
function mintCa(tag, { days = 3650 } = {}) {
  const key = join(WORK, `${tag}-ca.key`);
  const pem = join(WORK, `${tag}-ca.pem`);
  const cnf = join(WORK, `${tag}-ca.cnf`);
  sh(`openssl ecparam -name P-256 -genkey -noout -out ${key}`);
  writeFileSync(
    cnf,
    '[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=Hardening CA\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n',
  );
  sh(`openssl req -x509 -new -key ${key} -sha256 -days ${days} -out ${pem} -config ${cnf}`);
  return { key, pem, text: readFileSync(pem, 'utf8'), tag };
}

function issueLeaf(ca, tag, { keyAlg = 'ec', digest = 'sha256', ext = [], days = 3650 } = {}) {
  const key = join(WORK, `${tag}.key`);
  const csr = join(WORK, `${tag}.csr`);
  const pem = join(WORK, `${tag}.pem`);
  const cnf = join(WORK, `${tag}.cnf`);
  sh(
    keyAlg === 'rsa1024' ? `openssl genrsa -out ${key} 1024` : `openssl ecparam -name P-256 -genkey -noout -out ${key}`,
  );
  writeFileSync(
    cnf,
    [
      '[req]',
      'prompt=no',
      'distinguished_name=dn',
      '[dn]',
      'CN=Hardening Leaf',
      '[v3]',
      'basicConstraints=CA:FALSE',
      ...ext,
    ].join('\n'),
  );
  sh(`openssl req -new -key ${key} -out ${csr} -config ${cnf}`);
  sh(
    `openssl x509 -req -in ${csr} -CA ${ca.pem} -CAkey ${ca.key} -CAcreateserial -days ${days} -${digest} -out ${pem} -extfile ${cnf} -extensions v3`,
  );
  return readFileSync(pem, 'utf8');
}

const code = c => err => err instanceof PasskeyError && err.code === c;
// Some OpenSSL builds refuse to sign with SHA-1 / make 1024-bit RSA: skip those cases.
function tryMint(fn) {
  try {
    return fn();
  } catch {
    return null;
  }
}

describe('x509 — critical extensions', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  const ca = mintCa('crit');

  test('a certificate with an unknown critical extension is refused', () => {
    const leaf = issueLeaf(ca, 'crit-unknown', {
      ext: ['1.2.3.4.5.6 = critical,ASN1:UTF8String:hello'].map(e => `${e}`),
    });
    assert.throws(
      () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text] }),
      err =>
        err instanceof PasskeyError &&
        err.code === ErrorCode.ATTESTATION_INVALID &&
        /critical extension 1\.2\.3\.4\.5\.6/.test(err.message),
    );
  });

  test('allowCriticalExtensions names the OIDs the caller accepts', () => {
    const leaf = issueLeaf(ca, 'crit-allowed', { ext: ['1.2.3.4.5.6 = critical,ASN1:UTF8String:hello'] });
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text], allowCriticalExtensions: ['1.2.3.4.5.6'] });
  });

  test('the same extension, not critical, is fine', () => {
    const leaf = issueLeaf(ca, 'crit-noncrit', { ext: ['1.2.3.4.5.6 = ASN1:UTF8String:hello'] });
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text] });
  });

  test('well-known critical extensions (basicConstraints, keyUsage) are accepted', () => {
    const leaf = issueLeaf(ca, 'crit-known', {
      ext: ['basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature'],
    });
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text] });
  });

  test('allowCriticalExtensions must be an array of strings', () => {
    const leaf = issueLeaf(ca, 'crit-arg');
    assert.throws(
      () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text], allowCriticalExtensions: true }),
      code(ErrorCode.INVALID_ARGUMENT),
    );
  });
});

describe('x509 — weak certificate algorithms', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  const ca = mintCa('weak');

  test('a SHA-1 signed certificate is refused unless allowWeakCertAlgorithms', t => {
    const leaf = tryMint(() => issueLeaf(ca, 'weak-sha1', { digest: 'sha1' }));
    if (!leaf) {
      return t.skip('openssl cannot sign with SHA-1 here');
    }
    assert.throws(
      () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text] }),
      err =>
        err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID && /SHA-1|weak/i.test(err.message),
    );
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text], allowWeakCertAlgorithms: true });
  });

  test('a 1024-bit RSA key in the chain is refused unless allowWeakCertAlgorithms', t => {
    const leaf = tryMint(() => issueLeaf(ca, 'weak-rsa1024', { keyAlg: 'rsa1024' }));
    if (!leaf) {
      return t.skip('openssl cannot make a 1024-bit RSA key here');
    }
    assert.throws(
      () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text] }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID && /1024|RSA/.test(err.message),
    );
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text], allowWeakCertAlgorithms: true });
  });

  test('a trust anchor is never judged on its own algorithm', () => {
    // Anchors are the caller's explicit trust decision; only x5c certs are checked.
    const leaf = issueLeaf(ca, 'weak-ok');
    verifyChain({ x5c: [leaf], trustAnchors: [ca.text] });
  });

  test('allowWeakCertAlgorithms must be a boolean', () => {
    const leaf = issueLeaf(ca, 'weak-arg');
    assert.throws(
      () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text], allowWeakCertAlgorithms: 'yes' }),
      code(ErrorCode.INVALID_ARGUMENT),
    );
  });
});

describe(
  'x509 — an anchor found by issuer lookup must be valid too',
  { skip: !HAS_OPENSSL ? 'openssl not installed' : false },
  () => {
    test('an expired anchor does not terminate the chain', () => {
      const ca = mintCa('expiring', { days: 2 });
      const leaf = issueLeaf(ca, 'expiring-leaf', { days: 60 });
      // both valid now
      verifyChain({ x5c: [leaf], trustAnchors: [ca.text] });
      // leaf still valid in 10 days, the anchor is not
      assert.throws(
        () => verifyChain({ x5c: [leaf], trustAnchors: [ca.text], now: new Date(Date.now() + 10 * DAY) }),
        err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID && /anchor/i.test(err.message),
      );
    });
  },
);

describe('der — extension and algorithm readers', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  test('listExtensions reports each OID with its critical flag', () => {
    const ca = mintCa('der');
    const leaf = issueLeaf(ca, 'der-leaf', {
      ext: ['1.2.3.4.5.6 = critical,ASN1:UTF8String:x', '1.2.3.4.5.7 = ASN1:UTF8String:y'],
    });
    const der = new Uint8Array(Buffer.from(leaf.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64'));
    const exts = listExtensions(der);
    assert.deepEqual(
      exts.find(e => e.oid === '1.2.3.4.5.6'),
      { oid: '1.2.3.4.5.6', critical: true },
    );
    assert.deepEqual(
      exts.find(e => e.oid === '1.2.3.4.5.7'),
      { oid: '1.2.3.4.5.7', critical: false },
    );
    assert.equal(exts.find(e => e.oid === '2.5.29.19')?.critical, false);
    assert.equal(signatureAlgorithmOid(der), '1.2.840.10045.4.3.2'); // ecdsa-with-SHA256
  });

  test('listExtensions on a certificate with no extensions is empty', () => {
    // minimal TBS: [version][serial][sigAlg][issuer][validity][subject][spki] — no [3]
    const tlv = (tag, ...b) => [tag, b.length, ...b];
    const oid = tlv(0x06, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02);
    const algo = tlv(0x30, ...oid);
    const tbs = tlv(0x30, ...tlv(0x02, 1), ...algo, ...tlv(0x30), ...tlv(0x30), ...tlv(0x30), ...tlv(0x30));
    const cert = tlv(0x30, ...tbs, ...algo, ...tlv(0x03, 0));
    assert.deepEqual(listExtensions(new Uint8Array(cert)), []);
  });

  test('a duplicated extension is rejected', () => {
    const tlv = (tag, ...b) => [tag, b.length, ...b];
    const oid = tlv(0x06, 0x2a, 0x03); // 1.2.3
    const ext = tlv(0x30, ...oid, ...tlv(0x04, 0x05, 0x00));
    const exts = tlv(0xa3, ...tlv(0x30, ...ext, ...ext));
    const algo = tlv(0x30, ...tlv(0x06, 0x2a, 0x03));
    const tbs = tlv(0x30, ...tlv(0x02, 1), ...algo, ...tlv(0x30), ...tlv(0x30), ...tlv(0x30), ...tlv(0x30), ...exts);
    const cert = tlv(0x30, ...tbs, ...algo, ...tlv(0x03, 0));
    assert.throws(
      () => listExtensions(new Uint8Array(cert)),
      err => err instanceof PasskeyError && /duplicate/i.test(err.message),
    );
  });
});
