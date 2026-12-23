import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { createHash, createSign, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import {
  cborEncode,
  concat,
  coseEs256,
  makeAuthData,
  makeClientDataJSON,
  makeNoneResponse,
} from '../_helpers/webauthnFixture.js';
import { ErrorCode } from '../../src/errors.js';
import { HAS_OPENSSL, makeWorkDir } from '../_helpers/openssl.js';

const SECRET = 'a'.repeat(64);
const WORK = makeWorkDir('passkey-attestation-options-tests');

/** A self-signed packed attestation leaf that is also usable as its own trust anchor. */
function mintPackedLeaf() {
  const keyPath = join(WORK, 'leaf.key');
  const certPath = join(WORK, 'leaf.pem');
  const cnfPath = join(WORK, 'leaf.cnf');
  writeFileSync(
    cnfPath,
    [
      '[req]',
      'prompt = no',
      'distinguished_name = dn',
      'x509_extensions = v3_ext',
      '[dn]',
      'C = US',
      'O = Passkey Test',
      'OU = Authenticator Attestation',
      'CN = Packed Test',
      '[v3_ext]',
      'basicConstraints = critical, CA:FALSE',
    ].join('\n'),
  );
  execSync(`openssl ecparam -name P-256 -genkey -noout -out ${keyPath}`, { stdio: 'ignore' });
  execSync(`openssl req -x509 -new -key ${keyPath} -days 3650 -sha256 -out ${certPath} -config ${cnfPath}`, {
    stdio: 'ignore',
  });
  const pem = readFileSync(certPath, 'utf8');
  return { pem, der: new Uint8Array(new X509Certificate(pem).raw), keyPem: readFileSync(keyPath, 'utf8') };
}

describe('registration.finish — attestationOptions', () => {
  test('cannot replace what the authenticator sent', async () => {
    let calls = 0;
    const challengeStore = { incr: async () => ({ count: (calls += 1) }) };
    const { options, challengeToken } = await begin({
      rp: { id: 'example.com', name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
    });
    const { response } = makeNoneResponse({
      rpId: 'example.com',
      challengeBase64Url: options.challenge,
      origin: 'https://example.com',
    });
    const result = await finish({
      response,
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore,
      attestationOptions: { none: { attStmt: new Map([['injected', 1]]) } },
    });
    assert.equal(result.attestation.format, 'none');
  });

  test('cannot replace the trust anchors', { skip: !HAS_OPENSSL && 'openssl not installed' }, async () => {
    const leaf = mintPackedLeaf();
    const { options, challengeToken } = await begin({
      rp: { id: 'example.com', name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
    });
    const { response, authDataBytes, clientDataJSON } = makeNoneResponse({
      rpId: 'example.com',
      challengeBase64Url: options.challenge,
      origin: 'https://example.com',
    });
    const sig = createSign('SHA256')
      .update(authDataBytes)
      .update(createHash('sha256').update(clientDataJSON).digest())
      .sign(leaf.keyPem);
    const attStmt = new Map([
      ['alg', -7],
      ['sig', new Uint8Array(sig)],
      ['x5c', [leaf.der]],
    ]);
    const attestationObject = cborEncode(
      new Map([
        ['fmt', 'packed'],
        ['authData', authDataBytes],
        ['attStmt', attStmt],
      ]),
    );
    const result = await finish({
      response: {
        ...response,
        response: { ...response.response, attestationObject: Buffer.from(attestationObject).toString('base64url') },
      },
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
      trustAnchors: { packed: [leaf.pem] },
      attestationOptions: { packed: { trustAnchors: [] } },
    });
    assert.equal(result.attestation.trustPath, 'trust-anchor');
  });
});

/** A fido-u2f registration signed by `leaf`, ready for `finish`. */
async function u2fCeremony(leaf) {
  const { options, challengeToken } = await begin({
    rp: { id: 'example.com', name: 'Example' },
    user: { id: 'u_1', name: 'a', displayName: 'A' },
    challengeSecret: SECRET,
    challengeStore: { incr: async () => ({ count: 1 }) },
  });
  const jwk = new X509Certificate(leaf.pem).publicKey.export({ format: 'jwk' });
  const x = new Uint8Array(Buffer.from(jwk.x, 'base64url'));
  const y = new Uint8Array(Buffer.from(jwk.y, 'base64url'));
  const credentialId = Uint8Array.of(1, 2, 3, 4);
  const authData = makeAuthData({
    rpId: 'example.com',
    aaguid: new Uint8Array(16),
    credentialId,
    coseKey: coseEs256(x, y),
  });
  const clientDataJSON = makeClientDataJSON({
    type: 'webauthn.create',
    challengeBase64Url: options.challenge,
    origin: 'https://example.com',
  });
  const signed = concat(
    Uint8Array.of(0),
    authData.subarray(0, 32),
    new Uint8Array(createHash('sha256').update(clientDataJSON).digest()),
    credentialId,
    Uint8Array.of(4),
    x,
    y,
  );
  const attestationObject = cborEncode(
    new Map([
      ['fmt', 'fido-u2f'],
      ['authData', authData],
      [
        'attStmt',
        new Map([
          ['sig', new Uint8Array(createSign('SHA256').update(signed).sign(leaf.keyPem))],
          ['x5c', [leaf.der]],
        ]),
      ],
    ]),
  );
  const b64u = bytes => Buffer.from(bytes).toString('base64url');
  return options2 =>
    finish({
      response: {
        id: b64u(credentialId),
        rawId: b64u(credentialId),
        type: 'public-key',
        response: { clientDataJSON: b64u(clientDataJSON), attestationObject: b64u(attestationObject) },
      },
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
      ...options2,
    });
}

describe('registration.finish — format keys in trustAnchors and attestationOptions', () => {
  const skip = !HAS_OPENSSL && 'openssl not installed';
  const invalid = err => err.code === ErrorCode.INVALID_ARGUMENT;

  for (const key of ['fido-u2f', 'fidou2f', 'fidoU2f', 'FIDO-U2F']) {
    test(`trustAnchors key "${key}" anchors fido-u2f`, { skip }, async () => {
      const leaf = mintPackedLeaf();
      const run = await u2fCeremony(leaf);
      const result = await run({ trustAnchors: { [key]: [leaf.pem] } });
      assert.equal(result.attestation.trustPath, 'trust-anchor');
    });
  }

  test('a camelCase format in allowedAttestationFormats allows the format', { skip }, async () => {
    const leaf = mintPackedLeaf();
    const run = await u2fCeremony(leaf);
    const result = await run({ allowedAttestationFormats: ['fidoU2f'], trustAnchors: { fidoU2f: [leaf.pem] } });
    assert.equal(result.attestation.trustPath, 'trust-anchor');
  });

  test('a trustAnchors key that names no known format is refused', async () => {
    const run = await noneCeremony();
    await assert.rejects(run({ trustAnchors: { bogus: [] } }), invalid);
  });

  test('an attestationOptions key that names no known format is refused', async () => {
    const run = await noneCeremony();
    await assert.rejects(run({ attestationOptions: { androidSafetynetX: {} } }), invalid);
  });

  test('a trustAnchors value that is not an array is refused', async () => {
    const run = await noneCeremony();
    await assert.rejects(run({ trustAnchors: { packed: 'not an array' } }), invalid);
  });

  test('two keys for the same format are refused', async () => {
    const run = await noneCeremony();
    await assert.rejects(run({ trustAnchors: { 'fido-u2f': [], fidoU2f: [] } }), invalid);
  });
});

/** A fmt "none" registration, ready for `finish`. */
async function noneCeremony() {
  const { options, challengeToken } = await begin({
    rp: { id: 'example.com', name: 'Example' },
    user: { id: 'u_1', name: 'a', displayName: 'A' },
    challengeSecret: SECRET,
    challengeStore: { incr: async () => ({ count: 1 }) },
  });
  const { response } = makeNoneResponse({
    rpId: 'example.com',
    challengeBase64Url: options.challenge,
    origin: 'https://example.com',
  });
  return options2 =>
    finish({
      response,
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
      ...options2,
    });
}
