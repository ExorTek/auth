import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { verifyHmac, hmac } from '../../src/index.js';

describe('verifyHmac — non-canonical encodings are refused (malleability)', () => {
  const secret = 'shhh';
  const data = 'payload';
  const hex = hmac(data, secret);
  const b64 = hmac(data, secret, { encoding: 'base64' });
  const b64url = hmac(data, secret, { encoding: 'base64url' });

  it('accepts the canonical spellings', () => {
    assert.equal(verifyHmac(data, hex, secret), true);
    assert.equal(verifyHmac(data, hex.toUpperCase(), secret), false);
    assert.equal(verifyHmac(data, b64, secret, { encoding: 'base64' }), true);
    assert.equal(verifyHmac(data, b64url, secret, { encoding: 'base64url' }), true);
  });

  it('rejects hex with trailing garbage', () => {
    assert.equal(verifyHmac(data, hex + 'zz', secret), false);
    assert.equal(verifyHmac(data, hex + '!!junk', secret), false);
    assert.equal(verifyHmac(data, hex.slice(0, -1), secret), false);
  });

  it('rejects base64 with embedded whitespace or newlines', () => {
    const spaced = b64.slice(0, 8) + ' \n' + b64.slice(8);
    assert.equal(verifyHmac(data, spaced, secret, { encoding: 'base64' }), false);
  });

  it('rejects a base64url value passed as base64 (and the reverse)', () => {
    // Pick data whose MAC contains - or _ so the alphabets really differ.
    let d = 'x';
    for (let i = 0; i < 200 && !/[-_]/.test(hmac(d, secret, { encoding: 'base64url' })); i++) {
      d = 'x' + i;
    }
    const url = hmac(d, secret, { encoding: 'base64url' });
    assert.equal(verifyHmac(d, url, secret, { encoding: 'base64' }), false);
    assert.equal(verifyHmac(d, url, secret, { encoding: 'base64url' }), true);
  });

  it('rejects a non-canonical final base64 character', () => {
    // sha256 MAC is 32 bytes → base64 ends in "=" with 2 unused low bits.
    const last = b64[b64.length - 2];
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const idx = alphabet.indexOf(last);
    const sibling = alphabet[idx ^ 1];
    const forged = b64.slice(0, -2) + sibling + '=';
    assert.equal(verifyHmac(data, forged, secret, { encoding: 'base64' }), false);
  });
});

describe('verifyHmac — base64url padding', () => {
  const sig = hmac('payload', 'shhh', { encoding: 'base64url' });

  it('accepts no padding at all', () => {
    assert.equal(verifyHmac('payload', sig, 'shhh', { encoding: 'base64url' }), true);
    assert.equal(verifyHmac('payload', `${sig}=`, 'shhh', { encoding: 'base64url' }), false);
    assert.equal(verifyHmac('payload', `${sig}==`, 'shhh', { encoding: 'base64url' }), false);
  });
});
