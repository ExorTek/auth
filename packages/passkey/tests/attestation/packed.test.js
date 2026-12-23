import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, createPrivateKey, createSign, sign as signRaw, X509Certificate } from 'node:crypto';
import * as base64url from '../../src/internal/base64url.js';
import { verifyPacked } from '../../src/attestation/packed.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { coseEs256, hex } from '../_helpers/webauthnFixture.js';
import { HAS_OPENSSL, makeWorkDir } from '../_helpers/openssl.js';

const OPENSSL = 'openssl';
const WORK = makeWorkDir('passkey-packed-attestation-tests');

const SUBJECT = 'C = US\nCN = Packed Test\nOU = Authenticator Attestation\nO = Passkey Test';

// AAGUID OID 1.3.6.1.4.1.45724.1.1.4 — inner OCTET STRING wraps the
// 16-byte AAGUID.
function encodeAaguidExt(aaguid16) {
  return Buffer.concat([Buffer.from([0x04, 0x10]), Buffer.from(aaguid16)]);
}

/**
 * Generate a self-signed packed attestation leaf certificate.
 * Options:
 *   subject         — DN string
 *   ca              — set basicConstraints CA:TRUE when true
 *   aaguidExt       — 16-byte Uint8Array to embed in the AAGUID extension,
 *                     or null to omit the extension
 */
const KEYGEN = {
  p256: path => `${OPENSSL} ecparam -name P-256 -genkey -noout -out ${path}`,
  p384: path => `${OPENSSL} ecparam -name P-384 -genkey -noout -out ${path}`,
  rsa: path => `${OPENSSL} genrsa -out ${path} 2048`,
  ed25519: path => `${OPENSSL} genpkey -algorithm ed25519 -out ${path}`,
};

function mintPackedLeaf({ tag, subject, ca = false, aaguidExt = null, aaguidCritical = false, keyType = 'p256' }) {
  const keyPath = join(WORK, `pk-${tag}.key`);
  const certPath = join(WORK, `pk-${tag}.pem`);
  const cnfPath = join(WORK, `pk-${tag}.cnf`);
  execSync(KEYGEN[keyType](keyPath), { stdio: 'ignore' });

  const extLines = ['[v3_ext]', `basicConstraints = critical, CA:${ca ? 'TRUE' : 'FALSE'}`];
  if (aaguidExt) {
    const hexBytes = Buffer.from(encodeAaguidExt(aaguidExt)).toString('hex').match(/../g).join(':');
    extLines.push(`1.3.6.1.4.1.45724.1.1.4 = ${aaguidCritical ? 'critical,' : ''}DER:${hexBytes}`);
  }
  writeFileSync(
    cnfPath,
    ['[req]', 'prompt = no', 'distinguished_name = dn', 'req_extensions = v3_ext', '[dn]', subject, ...extLines].join(
      '\n',
    ),
  );

  const csrPath = join(WORK, `pk-${tag}.csr`);
  execSync(`${OPENSSL} req -new -key ${keyPath} -out ${csrPath} -config ${cnfPath}`, { stdio: 'ignore' });
  execSync(
    `${OPENSSL} x509 -req -in ${csrPath} -signkey ${keyPath} -days 3650 ${keyType === 'ed25519' ? '' : '-sha256'} -out ${certPath} -extfile ${cnfPath} -extensions v3_ext`,
    { stdio: 'ignore' },
  );
  const pem = readFileSync(certPath, 'utf8');
  const keyPem = readFileSync(keyPath, 'utf8');
  const cert = new X509Certificate(pem);
  const jwk = cert.publicKey.export({ format: 'jwk' });
  // The credential key: the leaf's own for P-256, a stand-in otherwise (the
  // packed full verifier never compares the two).
  const point = jwk.kty === 'EC' && jwk.crv === 'P-256' ? jwk : { x: 'A'.repeat(43), y: 'A'.repeat(43) };
  return {
    keyPem,
    pem,
    der: cert.raw,
    x: new Uint8Array(base64url.decode(point.x)),
    y: new Uint8Array(base64url.decode(point.y)),
  };
}

function buildPackedInputs({ rpId, credentialId, cert, aaguid }) {
  const rpIdHash = new Uint8Array(createHash('sha256').update(rpId).digest());
  const authDataBytes = new Uint8Array(37 + 16 + 2 + credentialId.byteLength + 18);
  authDataBytes.set(rpIdHash, 0);
  authDataBytes[32] = 0x41;
  authDataBytes.set(aaguid, 37);
  const credLen = new DataView(authDataBytes.buffer, 53, 2);
  credLen.setUint16(0, credentialId.byteLength, false);
  authDataBytes.set(credentialId, 55);
  const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());

  const attestedCredentialData = {
    aaguid,
    aaguidString: '00000000-0000-0000-0000-000000000000',
    credentialId,
    credentialPublicKey: coseEs256(cert.x, cert.y),
    credentialPublicKeyBytes: new Uint8Array(0),
  };
  return { authDataBytes, clientDataHash, attestedCredentialData };
}

function signPackedAttestation({ authDataBytes, clientDataHash, cert }) {
  const signed = new Uint8Array(authDataBytes.byteLength + clientDataHash.byteLength);
  signed.set(authDataBytes, 0);
  signed.set(clientDataHash, authDataBytes.byteLength);
  const key = createPrivateKey(cert.keyPem);
  if (key.asymmetricKeyType === 'ed25519') {
    return new Uint8Array(signRaw(null, signed, key));
  }
  const sig = createSign('SHA256')
    .update(signed)
    .sign({ key: createPrivateKey(cert.keyPem), dsaEncoding: 'der' });
  return new Uint8Array(sig);
}

describe('packed attestation — self mode', () => {
  test('rejects when attStmt.alg does not match credentialPublicKey.alg', () => {
    // Credential key advertises ES256 (-7); attStmt claims RS256 (-257).
    const attStmt = new Map([
      ['alg', -257],
      ['sig', new Uint8Array([1, 2, 3])],
    ]);
    const attestedCredentialData = {
      aaguid: new Uint8Array(16),
      aaguidString: '00000000-0000-0000-0000-000000000000',
      credentialId: hex('cafeface'),
      credentialPublicKey: coseEs256(new Uint8Array(32), new Uint8Array(32)),
      credentialPublicKeyBytes: new Uint8Array(0),
    };
    assert.throws(
      () =>
        verifyPacked({
          attStmt,
          authDataBytes: new Uint8Array(37),
          clientDataHash: new Uint8Array(32),
          attestedCredentialData,
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });
});

describe('packed attestation — full mode (x5c)', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  const credentialId = hex('c0ffee');
  const aaguid = hex('00112233445566778899aabbccddeeff');

  test('verifies a well-formed packed statement', () => {
    const cert = mintPackedLeaf({
      tag: 'ok',
      subject: SUBJECT,
      aaguidExt: aaguid,
    });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    const out = verifyPacked({ attStmt, ...inputs });
    assert.equal(out.format, 'packed');
    assert.equal(out.trustPath, 'no-anchor');
    assert.equal(out.aaguidExtensionOk, true);
  });

  test('an x5c entry must be exactly one DER certificate (no PEM or trailing bytes)', () => {
    // Certificate A signs; skeleton B carries the AAGUID extension A lacks.
    // OpenSSL reads the PEM of A after B, the extension walker reads B.
    const certA = mintPackedLeaf({ tag: 'smuggle-a', subject: SUBJECT });
    const certB = mintPackedLeaf({ tag: 'smuggle-b', subject: SUBJECT, aaguidExt: aaguid });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert: certA, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert: certA });
    const entries = {
      'skeleton + PEM': Buffer.concat([certB.der, Buffer.from('\n'), Buffer.from(certA.pem)]),
      'DER + one trailing byte': Buffer.concat([certA.der, Buffer.from([0])]),
      'PEM text as bytes': Buffer.from(certA.pem),
    };
    for (const [name, entry] of Object.entries(entries)) {
      const attStmt = new Map([
        ['alg', -7],
        ['sig', sig],
        ['x5c', [new Uint8Array(entry)]],
      ]);
      assert.throws(
        () => verifyPacked({ attStmt, ...inputs }),
        err => err.code === ErrorCode.ATTESTATION_INVALID,
        name,
      );
    }
    const plain = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [new Uint8Array(certA.der)]],
    ]);
    assert.equal(verifyPacked({ attStmt: plain, ...inputs }).format, 'packed');
  });

  test('rejects when leaf subject is missing OU=Authenticator Attestation', () => {
    const cert = mintPackedLeaf({
      tag: 'no-ou',
      subject: 'CN = Packed Test\nO = Passkey Test',
    });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyPacked({ attStmt, ...inputs }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });

  test('rejects when leaf basicConstraints CA is TRUE', () => {
    const cert = mintPackedLeaf({
      tag: 'ca-true',
      subject: SUBJECT,
      ca: true,
    });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyPacked({ attStmt, ...inputs }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });

  test("rejects when cert's AAGUID extension does not match authData AAGUID", () => {
    const otherAaguid = hex('ffffffffffffffffffffffffffffffff');
    const cert = mintPackedLeaf({
      tag: 'wrong-aaguid',
      subject: SUBJECT,
      aaguidExt: otherAaguid,
    });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyPacked({ attStmt, ...inputs }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });

  const stmtFor = (tag, opts) => {
    const cert = mintPackedLeaf({ tag, subject: SUBJECT, aaguidExt: aaguid, ...opts });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    return {
      inputs,
      attStmt: new Map([
        ['alg', -7],
        ['sig', sig],
        ['x5c', [cert.der]],
      ]),
    };
  };
  const invalid = err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID;

  for (const [field, subject] of [
    ['C', 'CN = Packed Test\nOU = Authenticator Attestation\nO = Passkey Test'],
    ['O', 'C = US\nCN = Packed Test\nOU = Authenticator Attestation'],
    ['CN', 'C = US\nOU = Authenticator Attestation\nO = Passkey Test'],
  ]) {
    test(`rejects a leaf subject without ${field} (§8.2 step 2.3), unless requireSubjectFields is off`, () => {
      const { inputs, attStmt } = stmtFor(`no-${field}`, { subject });
      assert.throws(() => verifyPacked({ attStmt, ...inputs }), invalid);
      assert.equal(verifyPacked({ attStmt, ...inputs, requireSubjectFields: false }).format, 'packed');
    });
  }

  test('rejects a leaf whose AAGUID extension is critical (§8.2.1)', () => {
    const { inputs, attStmt } = stmtFor('crit-aaguid', { aaguidCritical: true });
    assert.throws(
      () => verifyPacked({ attStmt, ...inputs }),
      err => invalid(err) && /critical/.test(err.message),
    );
  });

  test('requireSubjectFields must be a boolean', () => {
    const { inputs, attStmt } = stmtFor('arg', {});
    assert.throws(
      () => verifyPacked({ attStmt, ...inputs, requireSubjectFields: 'no' }),
      err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  test('trust-anchor path succeeds when the leaf is registered as an anchor', () => {
    const cert = mintPackedLeaf({
      tag: 'anchored',
      subject: SUBJECT,
      aaguidExt: aaguid,
    });
    const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
    const sig = signPackedAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    const out = verifyPacked({ attStmt, ...inputs, trustAnchors: [cert.pem] });
    assert.equal(out.trustPath, 'trust-anchor');
  });

  describe('the leaf key must fit attStmt.alg', () => {
    // Each signature below is valid for the leaf key: only the declared alg is wrong.
    const signedBy = (tag, keyType, alg) => {
      const cert = mintPackedLeaf({ tag, subject: SUBJECT, keyType });
      const inputs = buildPackedInputs({ rpId: 'example.com', credentialId, cert, aaguid });
      const sig = signPackedAttestation({ ...inputs, cert });
      const attStmt = new Map([
        ['alg', alg],
        ['sig', sig],
        ['x5c', [cert.der]],
      ]);
      return () => verifyPacked({ attStmt, ...inputs });
    };

    for (const alg of [-257, -8, -37, -35]) {
      test(`a P-256 leaf declared as ${alg} is refused`, () => {
        assert.throws(signedBy(`p256-as-${-alg}`, 'p256', alg), invalid);
      });
    }

    test('a P-384 leaf declared as ES256 (-7) is refused', () => {
      assert.throws(signedBy('p384-as-7', 'p384', -7), invalid);
    });

    test('an RSA leaf declared as ES256 (-7) is refused', () => {
      assert.throws(signedBy('rsa-as-7', 'rsa', -7), invalid);
    });

    test('an Ed25519 leaf declared as ES256 (-7) is a PasskeyError, not a raw OpenSSL error', () => {
      assert.throws(signedBy('ed25519-as-7', 'ed25519', -7), invalid);
    });

    test('the matching alg still verifies', () => {
      assert.equal(signedBy('rsa-as-257', 'rsa', -257)().format, 'packed');
      assert.equal(signedBy('p256-as-7', 'p256', -7)().format, 'packed');
    });
  });
});
