import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, createPrivateKey, createSign, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { base64url } from '@exortek/crypto/encode';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { cborEncode, coseEs256, concat, hex, makeAuthData, makeClientDataJSON } from '../_helpers/webauthnFixture.js';

const HAS_OPENSSL = (() => {
  try {
    execSync('openssl version', { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();
// Unique per run: parallel test runs must not share key / certificate files.
const WORK = HAS_OPENSSL ? mkdtempSync(join(tmpdir(), 'passkey-finish-opt-outs-')) : '';
after(() => WORK && rmSync(WORK, { recursive: true, force: true }));
const sh = cmd => execSync(cmd, { stdio: 'ignore' });

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);
const CRIT_OID = '1.2.3.4.5.6';
const SUBJECT = 'C=US\nO=Passkey Test\nOU=Authenticator Attestation\nCN=Opt-out Leaf';

function mintCa(tag) {
  const key = join(WORK, `${tag}-ca.key`);
  const pem = join(WORK, `${tag}-ca.pem`);
  const cnf = join(WORK, `${tag}-ca.cnf`);
  sh(`openssl ecparam -name P-256 -genkey -noout -out ${key}`);
  writeFileSync(
    cnf,
    '[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=v3\n[dn]\nCN=Opt-out CA\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n',
  );
  sh(`openssl req -x509 -new -key ${key} -sha256 -days 3650 -out ${pem} -config ${cnf}`);
  return { key, pem, text: readFileSync(pem, 'utf8') };
}

function mintLeaf(ca, tag, { digest = 'sha256', ext = [] } = {}) {
  const key = join(WORK, `${tag}.key`);
  const csr = join(WORK, `${tag}.csr`);
  const pem = join(WORK, `${tag}.pem`);
  const cnf = join(WORK, `${tag}.cnf`);
  sh(`openssl ecparam -name P-256 -genkey -noout -out ${key}`);
  writeFileSync(
    cnf,
    ['[req]', 'prompt=no', 'distinguished_name=dn', '[dn]', SUBJECT, '[v3]', 'basicConstraints=CA:FALSE', ...ext].join(
      '\n',
    ),
  );
  sh(`openssl req -new -key ${key} -out ${csr} -config ${cnf}`);
  sh(
    `openssl x509 -req -in ${csr} -CA ${ca.pem} -CAkey ${ca.key} -CAcreateserial -days 3650 -${digest} -out ${pem} -extfile ${cnf} -extensions v3`,
  );
  return { keyPem: readFileSync(key, 'utf8'), der: new X509Certificate(readFileSync(pem)).raw };
}

// A packed full-attestation registration: credential key is fresh, the
// attestation key is the CA-issued leaf.
async function packedRegistration(leaf, finishExtra) {
  const store = new Map();
  const incrStore = {
    async incr(key, ttlMs) {
      const e = store.get(key);
      if (!e || e.expiresAt <= Date.now()) {
        const fresh = { count: 1, expiresAt: Date.now() + ttlMs };
        store.set(key, fresh);
        return fresh;
      }
      e.count += 1;
      return e;
    },
    async get(key) {
      return store.get(key) ?? null;
    },
    async delete(key) {
      store.delete(key);
    },
  };
  const beginRes = await begin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: incrStore,
    attestation: 'direct',
  });
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const coseKey = coseEs256(new Uint8Array(base64url.decode(jwk.x)), new Uint8Array(base64url.decode(jwk.y)));
  const credentialId = hex('abcdef0123456789');
  const authDataBytes = makeAuthData({
    rpId: RP_ID,
    flags: 0x45,
    counter: 0,
    aaguid: hex('00112233445566778899aabbccddeeff'),
    credentialId,
    coseKey,
  });
  const clientDataJSON = makeClientDataJSON({
    type: 'webauthn.create',
    challengeBase64Url: beginRes.options.challenge,
    origin: ORIGIN,
  });
  const clientDataHash = new Uint8Array(createHash('sha256').update(clientDataJSON).digest());
  const sig = createSign('SHA256')
    .update(concat(authDataBytes, clientDataHash))
    .sign({ key: createPrivateKey(leaf.keyPem), dsaEncoding: 'der' });
  const attestationObject = cborEncode(
    new Map([
      ['fmt', 'packed'],
      ['authData', authDataBytes],
      [
        'attStmt',
        new Map([
          ['alg', -7],
          ['sig', new Uint8Array(sig)],
          ['x5c', [leaf.der]],
        ]),
      ],
    ]),
  );
  return finish({
    response: {
      id: base64url.encode(credentialId),
      rawId: base64url.encode(credentialId),
      type: 'public-key',
      response: {
        clientDataJSON: base64url.encode(clientDataJSON),
        attestationObject: base64url.encode(attestationObject),
      },
    },
    challengeToken: beginRes.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: incrStore,
    expectedUserId: 'u_1',
    ...finishExtra,
  });
}

const refused = err =>
  err instanceof PasskeyError &&
  (err.code === ErrorCode.ATTESTATION_INVALID || err.code === ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING);

describe(
  'registration.finish — chain opt-outs reach the attestation verifier',
  {
    skip: !HAS_OPENSSL ? 'openssl not installed' : false,
  },
  () => {
    const ca = mintCa('finish');
    const trustAnchors = { packed: [ca.text] };

    test('a clean chain verifies against the anchor', async () => {
      const res = await packedRegistration(mintLeaf(ca, 'ok'), { trustAnchors, requireTrustAnchor: true });
      assert.equal(res.attestation.trustPath, 'trust-anchor');
      assert.equal(res.attestation.verified, true);
    });

    test('an unknown critical extension is refused by default', async () => {
      const leaf = mintLeaf(ca, 'crit-default', { ext: [`${CRIT_OID} = critical,ASN1:UTF8String:hello`] });
      await assert.rejects(packedRegistration(leaf, { trustAnchors }), refused);
    });

    test('top-level allowCriticalExtensions accepts it', async () => {
      const leaf = mintLeaf(ca, 'crit-top', { ext: [`${CRIT_OID} = critical,ASN1:UTF8String:hello`] });
      const res = await packedRegistration(leaf, { trustAnchors, allowCriticalExtensions: [CRIT_OID] });
      assert.equal(res.attestation.trustPath, 'trust-anchor');
    });

    test('a SHA-1 signed attestation certificate is refused by default', async t => {
      let leaf;
      try {
        leaf = mintLeaf(ca, 'sha1-default', { digest: 'sha1' });
      } catch {
        return t.skip('openssl cannot sign with SHA-1 here');
      }
      await assert.rejects(packedRegistration(leaf, { trustAnchors }), refused);
    });

    test('top-level allowWeakCertAlgorithms accepts it', async t => {
      let leaf;
      try {
        leaf = mintLeaf(ca, 'sha1-top', { digest: 'sha1' });
      } catch {
        return t.skip('openssl cannot sign with SHA-1 here');
      }
      const res = await packedRegistration(leaf, { trustAnchors, allowWeakCertAlgorithms: true });
      assert.equal(res.attestation.trustPath, 'trust-anchor');
    });
  },
);
