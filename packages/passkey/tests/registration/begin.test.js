import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/registration/begin.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

const store = {
  async incr() {
    return { count: 1, expiresAt: Date.now() + 60_000 };
  },
};
const base = () => ({
  rp: { id: 'example.com', name: 'Example' },
  user: { id: 'u_1', name: 'a', displayName: 'A' },
  challengeSecret: 'a'.repeat(64),
  challengeStore: store,
});
const bad = (extra, pattern) =>
  assert.rejects(
    () => begin({ ...base(), ...extra }),
    err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT && pattern.test(err.message),
  );

describe('registration.begin pass-through validation', () => {
  test('timeoutMs must be a positive integer', async () => {
    for (const timeoutMs of [0, -1, 1.5, '60000', NaN, Infinity]) {
      await bad({ timeoutMs }, /timeoutMs/);
    }
    const ok = await begin({ ...base(), timeoutMs: 30_000 });
    assert.equal(ok.options.timeout, 30_000);
  });

  test('authenticatorSelection is checked field by field', async () => {
    await bad({ authenticatorSelection: 'platform' }, /authenticatorSelection/);
    await bad({ authenticatorSelection: { authenticatorAttachment: 'usb' } }, /authenticatorAttachment/);
    await bad({ authenticatorSelection: { residentKey: 'yes' } }, /residentKey/);
    await bad({ authenticatorSelection: { userVerification: 'always' } }, /userVerification/);
    await bad({ authenticatorSelection: { requireResidentKey: 'true' } }, /requireResidentKey/);
    const ok = await begin({
      ...base(),
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'required',
        userVerification: 'required',
      },
    });
    assert.equal(ok.options.authenticatorSelection.residentKey, 'required');
  });

  test('excludeCredentials entries are validated', async () => {
    await bad({ excludeCredentials: 'x' }, /excludeCredentials/);
    await bad({ excludeCredentials: [{}] }, /excludeCredentials\[0\]\.id/);
    await bad({ excludeCredentials: [{ id: '' }] }, /excludeCredentials\[0\]\.id/);
    await bad({ excludeCredentials: [{ id: 'not base64url!' }] }, /excludeCredentials\[0\]\.id/);
    await bad({ excludeCredentials: [{ id: 'AAAA', type: 'password' }] }, /type/);
    await bad({ excludeCredentials: [{ id: 'AAAA', transports: 'usb' }] }, /transports/);
    const ok = await begin({
      ...base(),
      excludeCredentials: [{ id: new Uint8Array([1, 2, 3]), transports: ['usb'] }, { id: 'AQID' }],
    });
    assert.equal(ok.options.excludeCredentials[0].id, 'AQID');
  });

  test('supportedAlgorithms must be known COSE ids', async () => {
    await bad({ supportedAlgorithms: [] }, /supportedAlgorithms/);
    await bad({ supportedAlgorithms: [-65535] }, /supportedAlgorithms/);
    await bad({ supportedAlgorithms: ['-7'] }, /supportedAlgorithms/);
    await bad({ supportedAlgorithms: -7 }, /supportedAlgorithms/);
    const ok = await begin({ ...base(), supportedAlgorithms: [-7, -7, -257] });
    assert.deepEqual(
      ok.options.pubKeyCredParams.map(p => p.alg),
      [-7, -257],
    );
  });

  test('duplicate hints are removed', async () => {
    const ok = await begin({ ...base(), hints: ['hybrid', 'security-key', 'hybrid'] });
    assert.deepEqual(ok.options.hints, ['hybrid', 'security-key']);
  });
});

describe('registration.begin user.id', () => {
  test('an empty user.id is INVALID_ARGUMENT from passkey itself', async () => {
    await bad({ user: { id: '', name: 'a', displayName: 'A' } }, /user\.id/);
  });
});
