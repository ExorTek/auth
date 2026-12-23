import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { sign, verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const tokenWithTyp = typ => sign({ a: 1 }, SECRET, { alg: 'HS256', typ, expiresIn: 60 });

// RFC 7515 §4.1.9: typ is a media type, compared case-insensitively, whose
// "application/" prefix may be left out. RFC 9068 §4 asks a resource
// server to accept both at+jwt and application/at+jwt.
test('typ: compared as a media type', async () => {
  for (const typ of ['at+jwt', 'AT+JWT', 'application/at+jwt', 'Application/At+JWT']) {
    const { header } = await verify(await tokenWithTyp(typ), SECRET, { alg: ['HS256'], typ: 'at+jwt' });
    assert.equal(header.typ, typ, 'the header value is returned untouched');
  }
  await verify(await tokenWithTyp('at+jwt'), SECRET, { alg: ['HS256'], typ: 'application/AT+JWT' });
  await verify(await tokenWithTyp('jwt'), SECRET, { alg: ['HS256'], typ: ['x', 'JWT'] });
});

test('typ: a different media type is still refused', async () => {
  for (const typ of ['JWT', 'application/jwt', 'text/at+jwt', 'application/x/at+jwt', 'at+jwt ']) {
    await assert.rejects(
      async () => verify(await tokenWithTyp(typ), SECRET, { alg: ['HS256'], typ: 'at+jwt' }),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_TYP,
      typ,
    );
  }
});

test('typ option: must be a string or an array of strings', async () => {
  const token = await tokenWithTyp('JWT');
  for (const typ of [5, [5], ['JWT', null]]) {
    await assert.rejects(
      () => verify(token, SECRET, { alg: ['HS256'], typ }),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
});
