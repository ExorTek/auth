import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { writeFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, createPrivateKey, createSign, generateKeyPairSync, X509Certificate } from 'node:crypto';
import * as base64url from '../../src/internal/base64url.js';
import { verifyAndroidKey } from '../../src/attestation/android-key.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { coseEs256, hex } from '../_helpers/webauthnFixture.js';
import { HAS_OPENSSL, makeWorkDir } from '../_helpers/openssl.js';

const OPENSSL = 'openssl';
const WORK = makeWorkDir('passkey-android-key-attestation-tests');

/**
 * Encode a minimal KeyDescription DER for the extension body.
 * Layout with the challenge at index 4:
 *   SEQUENCE {
 *     INTEGER 3,          -- attestationVersion
 *     ENUMERATED 2,       -- attestationSecurityLevel = STRONGBOX
 *     INTEGER 4,          -- keymasterVersion
 *     ENUMERATED 1,       -- keymasterSecurityLevel = TRUSTED_ENVIRONMENT
 *     OCTET STRING challenge (32 bytes),
 *     OCTET STRING uniqueId (0 bytes),
 *     SEQUENCE { }        -- softwareEnforced
 *     SEQUENCE { purpose [1] {2}, origin [702] 0 }  -- hardwareEnforced (default)
 *   }
 */
function encodeKeyDescription(
  challenge32,
  { allApplications = false, origin = 0, purpose = [2], omitOrigin = false, scopeInSoftware = false } = {},
) {
  // purpose [1] EXPLICIT SET OF INTEGER, origin [702] EXPLICIT INTEGER (tag BF 85 3E).
  const scope = Buffer.concat([
    ...(purpose === null
      ? []
      : [
          Buffer.from([
            0xa1,
            2 + 3 * purpose.length,
            0x31,
            3 * purpose.length,
            ...purpose.flatMap(p => [0x02, 0x01, p]),
          ]),
        ]),
    ...(omitOrigin ? [] : [Buffer.from([0xbf, 0x85, 0x3e, 0x03, 0x02, 0x01, origin])]),
  ]);
  const list = body => Buffer.concat([Buffer.from([0x30, body.length]), body]);
  // softwareEnforced: empty, or carrying allApplications [600] EXPLICIT
  // NULL (tag BF 84 58, then NULL 05 00) to exercise the §8.4 step-4
  // rejection.
  const allApps = allApplications ? Buffer.from([0xbf, 0x84, 0x58, 0x02, 0x05, 0x00]) : Buffer.alloc(0);
  const softwareEnforced = list(Buffer.concat([allApps, scopeInSoftware ? scope : Buffer.alloc(0)]));
  const hardwareEnforced = list(scopeInSoftware ? Buffer.alloc(0) : scope);
  const parts = [
    // INTEGER 3
    Buffer.from([0x02, 0x01, 0x03]),
    // ENUMERATED 2
    Buffer.from([0x0a, 0x01, 0x02]),
    // INTEGER 4
    Buffer.from([0x02, 0x01, 0x04]),
    // ENUMERATED 1
    Buffer.from([0x0a, 0x01, 0x01]),
    // OCTET STRING challenge (short-form length, 32 bytes)
    Buffer.concat([Buffer.from([0x04, challenge32.length]), Buffer.from(challenge32)]),
    // OCTET STRING (empty uniqueId)
    Buffer.from([0x04, 0x00]),
    softwareEnforced,
    hardwareEnforced,
  ];
  const body = Buffer.concat(parts);
  const header = Buffer.from([0x30, body.length]); // Short-form (< 128 bytes)
  return Buffer.concat([header, body]);
}

/**
 * Generate an EC P-256 keypair and self-signed cert carrying the
 * Android Key attestation extension with `challenge32`.
 */
function mintAndroidKeyCert(challenge32, keyDescOpts = {}) {
  const keyPath = join(WORK, 'ak.key');
  const certPath = join(WORK, 'ak.pem');
  const cnfPath = join(WORK, 'ak.cnf');
  execSync(`${OPENSSL} ecparam -name P-256 -genkey -noout -out ${keyPath}`, { stdio: 'ignore' });

  const extDer = encodeKeyDescription(challenge32, keyDescOpts);
  const extHex = extDer.toString('hex').match(/../g).join(':');

  writeFileSync(
    cnfPath,
    [
      '[req]',
      'prompt = no',
      'distinguished_name = dn',
      'req_extensions = v3_ext',
      '[dn]',
      'CN = Android Key Attestation Test',
      '[v3_ext]',
      `1.3.6.1.4.1.11129.2.1.17 = DER:${extHex}`,
    ].join('\n'),
  );

  const csrPath = join(WORK, 'ak.csr');
  execSync(`${OPENSSL} req -new -key ${keyPath} -out ${csrPath} -config ${cnfPath}`, { stdio: 'ignore' });
  execSync(
    `${OPENSSL} x509 -req -in ${csrPath} -signkey ${keyPath} -days 3650 -sha256 -out ${certPath} -extfile ${cnfPath} -extensions v3_ext`,
    { stdio: 'ignore' },
  );
  const pem = readFileSync(certPath, 'utf8');
  const keyPem = readFileSync(keyPath, 'utf8');
  const cert = new X509Certificate(pem);
  const jwk = cert.publicKey.export({ format: 'jwk' });
  return {
    keyPem,
    pem,
    der: cert.raw,
    x: new Uint8Array(base64url.decode(jwk.x)),
    y: new Uint8Array(base64url.decode(jwk.y)),
  };
}

function buildAndroidKeyInputs({ rpId, credentialId, cert }) {
  const rpIdHash = new Uint8Array(createHash('sha256').update(rpId).digest());
  const authDataBytes = new Uint8Array(37 + credentialId.byteLength + 18);
  authDataBytes.set(rpIdHash, 0);
  authDataBytes[32] = 0x41;
  const credLen = new DataView(authDataBytes.buffer, 53, 2);
  credLen.setUint16(0, credentialId.byteLength, false);
  authDataBytes.set(credentialId, 55);

  const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());

  const attestedCredentialData = {
    aaguid: new Uint8Array(16),
    aaguidString: '00000000-0000-0000-0000-000000000000',
    credentialId,
    credentialPublicKey: coseEs256(cert.x, cert.y),
    credentialPublicKeyBytes: new Uint8Array(0),
  };

  return { authDataBytes, clientDataHash, attestedCredentialData };
}

function signAttestation({ authDataBytes, clientDataHash, cert }) {
  const signed = new Uint8Array(authDataBytes.byteLength + clientDataHash.byteLength);
  signed.set(authDataBytes, 0);
  signed.set(clientDataHash, authDataBytes.byteLength);
  const sig = createSign('SHA256')
    .update(signed)
    .sign({ key: createPrivateKey(cert.keyPem), dsaEncoding: 'der' });
  return new Uint8Array(sig);
}

describe('android-key attestation — happy path', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  test('verifies a well-formed android-key statement', () => {
    const credentialId = hex('c0ffee');
    // Compute clientDataHash first so we can bake it into the cert.
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    const cert = mintAndroidKeyCert(clientDataHash);
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
    const sig = signAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    const out = verifyAndroidKey({ attStmt, ...inputs });
    assert.equal(out.format, 'android-key');
    assert.equal(out.trustPath, 'no-anchor');
  });
});

describe('android-key attestation — rejections', { skip: !HAS_OPENSSL ? 'openssl not installed' : false }, () => {
  test('rejects a P-256 leaf declared as RS256 (-257): the key must fit attStmt.alg', () => {
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    const cert = mintAndroidKeyCert(clientDataHash);
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId: hex('c0ffee'), cert });
    const sig = signAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -257],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyAndroidKey({ attStmt, ...inputs }),
      err =>
        err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID && /attStmt\.alg/.test(err.message),
    );
  });

  test('rejects when attestationChallenge does not match clientDataHash', () => {
    const credentialId = hex('01');
    // Bake a WRONG challenge into the extension.
    const cert = mintAndroidKeyCert(new Uint8Array(32));
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
    const sig = signAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyAndroidKey({ attStmt, ...inputs }),
      err => err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID,
    );
  });

  test('rejects when KeyDescription carries allApplications [600]', () => {
    const credentialId = hex('0a');
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    // Correct challenge + valid signature, but the key is scoped to
    // allApplications — must be rejected on the §8.4 step-4 gate.
    const cert = mintAndroidKeyCert(clientDataHash, { allApplications: true });
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
    const sig = signAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyAndroidKey({ attStmt, ...inputs }),
      err =>
        err instanceof PasskeyError &&
        err.code === ErrorCode.ATTESTATION_INVALID &&
        /allApplications/.test(err.message),
    );
  });

  test('rejects when signature is bad', () => {
    const credentialId = hex('02');
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    const cert = mintAndroidKeyCert(clientDataHash);
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', new Uint8Array(64)], // zeroed signature — will not verify
      ['x5c', [cert.der]],
    ]);
    assert.throws(
      () => verifyAndroidKey({ attStmt, ...inputs }),
      err => err instanceof PasskeyError && err.code === ErrorCode.SIGNATURE_INVALID,
    );
  });

  test('rejects when leaf public key does not match credentialPublicKey', () => {
    const credentialId = hex('03');
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    const cert = mintAndroidKeyCert(clientDataHash);
    const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
    // Swap credentialPublicKey to a real, but different, EC point.
    const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
    inputs.attestedCredentialData.credentialPublicKey = coseEs256(
      new Uint8Array(base64url.decode(other.x)),
      new Uint8Array(base64url.decode(other.y)),
    );
    const sig = signAttestation({ ...inputs, cert });
    const attStmt = new Map([
      ['alg', -7],
      ['sig', sig],
      ['x5c', [cert.der]],
    ]);
    assert.throws(() => verifyAndroidKey({ attStmt, ...inputs }), /SPKI mismatch/);
  });
});

describe(
  'android-key attestation — key scope (§8.4 step 4)',
  { skip: !HAS_OPENSSL ? 'openssl not installed' : false },
  () => {
    const credentialId = hex('0b');
    const clientDataHash = new Uint8Array(createHash('sha256').update('client-data-hash-here-32-bytes!!').digest());
    const stmt = keyDescOpts => {
      const cert = mintAndroidKeyCert(clientDataHash, keyDescOpts);
      const inputs = buildAndroidKeyInputs({ rpId: 'example.com', credentialId, cert });
      const sig = signAttestation({ ...inputs, cert });
      return {
        inputs,
        attStmt: new Map([
          ['alg', -7],
          ['sig', sig],
          ['x5c', [cert.der]],
        ]),
      };
    };
    const invalid = pattern => err =>
      err instanceof PasskeyError && err.code === ErrorCode.ATTESTATION_INVALID && pattern.test(err.message);

    test('a key whose origin is not KM_ORIGIN_GENERATED is refused', () => {
      const { inputs, attStmt } = stmt({ origin: 2 }); // KM_ORIGIN_IMPORTED
      assert.throws(() => verifyAndroidKey({ attStmt, ...inputs }), invalid(/origin/));
    });

    test('a key with no origin tag is refused', () => {
      const { inputs, attStmt } = stmt({ omitOrigin: true });
      assert.throws(() => verifyAndroidKey({ attStmt, ...inputs }), invalid(/origin/));
    });

    test('a key whose purpose lacks KM_PURPOSE_SIGN is refused', () => {
      const { inputs, attStmt } = stmt({ purpose: [3] }); // verify-only
      assert.throws(() => verifyAndroidKey({ attStmt, ...inputs }), invalid(/purpose/));
    });

    test('a key with no purpose tag is refused', () => {
      const { inputs, attStmt } = stmt({ purpose: null });
      assert.throws(() => verifyAndroidKey({ attStmt, ...inputs }), invalid(/purpose/));
    });

    test('purpose may list several values as long as SIGN is one of them', () => {
      const { inputs, attStmt } = stmt({ purpose: [3, 2] });
      assert.equal(verifyAndroidKey({ attStmt, ...inputs }).format, 'android-key');
    });

    test('scope found only in softwareEnforced passes, unless requireHardware', () => {
      const { inputs, attStmt } = stmt({ scopeInSoftware: true });
      assert.equal(verifyAndroidKey({ attStmt, ...inputs }).format, 'android-key');
      assert.throws(() => verifyAndroidKey({ attStmt, ...inputs, requireHardware: true }), invalid(/hardware|origin/));
    });

    test('requireHardware accepts a key whose scope is teeEnforced', () => {
      const { inputs, attStmt } = stmt({});
      assert.equal(verifyAndroidKey({ attStmt, ...inputs, requireHardware: true }).format, 'android-key');
    });

    test('requireHardware must be a boolean', () => {
      const { inputs, attStmt } = stmt({});
      assert.throws(
        () => verifyAndroidKey({ attStmt, ...inputs, requireHardware: 'yes' }),
        err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    });
  },
);
