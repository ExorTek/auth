import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { hmac } from '../src/hmac.js';

// RFC 4231 test case 2.
const KEY = 'Jefe';
const DATA = 'what do ya want for nothing?';
const SHA256 = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';

describe('shared/hmac', () => {
  test('matches the RFC 4231 vector', () => {
    assert.equal(hmac('sha256', KEY, DATA, 'hex'), SHA256);
  });

  test('returns a Buffer without an encoding', () => {
    assert.deepEqual(hmac('sha256', KEY, DATA), Buffer.from(SHA256, 'hex'));
  });
});
