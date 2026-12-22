import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { createHash, createSign, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { cborEncode, makeNoneResponse } from '../_helpers/webauthnFixture.js';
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
