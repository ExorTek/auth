import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { sign, signDetached, verify, verifyDetached, decode, signJson, verifyJson, ErrorCode } from '../src/index.js';

const secret = randomBytes(32);

// Hand-build an HS256 token so the header can carry anything.
function forge(header, payloadSegment, { b64 = true } = {}) {
  const encHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
  const input = b64 ? `${encHeader}.${payloadSegment}` : `${encHeader}.${payloadSegment}`;
  const sig = createHmac('sha256', secret).update(input).digest('base64url');
  return { token: `${encHeader}.${payloadSegment}.${sig}`, encHeader, sig };
}

const rejects = (fn, code) => assert.rejects(fn, err => err.code === code);

test('verify — b64:false without crit is rejected (RFC 7797 §6)', async () => {
  const { token } = forge({ alg: 'HS256', b64: false }, 'raw-payload');
  await rejects(() => verify(token, secret, { alg: ['HS256'] }), ErrorCode.INVALID_HEADER);
});

test('verify — b64:false with crit lacking "b64" is rejected', async () => {
  const { token } = forge({ alg: 'HS256', b64: false, crit: ['exp'], exp: 1 }, 'raw-payload');
  await rejects(
    () => verify(token, secret, { alg: ['HS256'], knownCriticalHeaders: ['exp'] }),
    ErrorCode.INVALID_HEADER,
  );
});

test('verify — non-boolean b64 is rejected', async () => {
  const { token } = forge({ alg: 'HS256', b64: 'false' }, Buffer.from('x').toString('base64url'));
  await rejects(() => verify(token, secret, { alg: ['HS256'] }), ErrorCode.INVALID_HEADER);
});

test('verifyDetached — b64:false without crit is rejected', async () => {
  const { encHeader } = forge({ alg: 'HS256', b64: false }, '');
  const payload = Buffer.from('raw');
  const sig = createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(`${encHeader}.`), payload]))
    .digest('base64url');
  await rejects(
    () => verifyDetached(`${encHeader}..${sig}`, payload, secret, { alg: ['HS256'] }),
    ErrorCode.INVALID_HEADER,
  );
});

test('decode — non-boolean b64 is rejected', () => {
  const { token } = forge({ alg: 'HS256', b64: 'false' }, 'abc');
  assert.throws(
    () => decode(token),
    err => err.code === ErrorCode.INVALID_HEADER,
  );
});

test('sign — options.header cannot smuggle b64', async () => {
  await rejects(() => sign('x', secret, { alg: 'HS256', header: { b64: false } }), ErrorCode.INVALID_HEADER);
});

test('sign — options.header cannot carry crit or alg', async () => {
  await rejects(() => sign('x', secret, { alg: 'HS256', header: { crit: ['b64'] } }), ErrorCode.INVALID_HEADER);
  await rejects(() => sign('x', secret, { alg: 'HS256', header: { alg: 'HS512' } }), ErrorCode.INVALID_HEADER);
});

test('signDetached — options.header cannot smuggle b64', async () => {
  await rejects(
    () => signDetached(Buffer.from('x'), secret, { alg: 'HS256', header: { b64: false } }),
    ErrorCode.INVALID_HEADER,
  );
});

test('signJson — b64:false in a protected header is refused', async () => {
  await rejects(
    () => signJson('x', [{ key: secret, options: { alg: 'HS256', header: { b64: false }, crit: ['b64'] } }]),
    ErrorCode.INVALID_HEADER,
  );
});

test('verifyJson — b64:false is refused with CRIT_UNSUPPORTED', async () => {
  const protectedHeader = Buffer.from(JSON.stringify({ alg: 'HS256', b64: false, crit: ['b64'] })).toString(
    'base64url',
  );
  const payload = Buffer.from('{"a":1}').toString('base64url');
  const signature = createHmac('sha256', secret).update(`${protectedHeader}.${payload}`).digest('base64url');
  await rejects(
    () => verifyJson({ payload, signatures: [{ protected: protectedHeader, signature }] }, secret, { alg: ['HS256'] }),
    ErrorCode.CRIT_UNSUPPORTED,
  );
});
