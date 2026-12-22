import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import * as relatedOrigins from '../../src/webauthn/related-origins.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

const invalid = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;

describe('relatedOrigins.wellKnown', () => {
  test('builds the /.well-known/webauthn document', () => {
    assert.deepEqual(
      relatedOrigins.wellKnown({ origins: ['https://example.co.uk', 'https://example.de', 'https://example.co.uk'] }),
      { origins: ['https://example.co.uk', 'https://example.de'] },
    );
  });

  test('refuses anything that is not a bare https origin', () => {
    for (const bad of [
      'http://example.de',
      'https://example.de/',
      'https://example.de/path',
      'https://*.example.de',
      'https://EXAMPLE.de',
      'example.de',
      'android:apk-key-hash:abc',
      42,
    ]) {
      assert.throws(() => relatedOrigins.wellKnown({ origins: [bad] }), invalid, String(bad));
    }
    assert.throws(() => relatedOrigins.wellKnown({ origins: [] }), invalid);
    assert.throws(() => relatedOrigins.wellKnown(), invalid);
  });
});

describe('relatedOrigins.assertExpectedOrigins', () => {
  const rpId = 'example.com';
  const related = ['https://example.de'];

  test('accepts the RP ID host, its subdomains and listed related origins', () => {
    relatedOrigins.assertExpectedOrigins({
      rpId,
      related,
      expectedOrigin: ['https://example.com', 'https://login.example.com:8443', 'https://example.de'],
    });
    relatedOrigins.assertExpectedOrigins({ rpId: 'localhost', expectedOrigin: 'http://localhost:3000' });
  });

  test('refuses an origin that the RP ID does not cover', () => {
    for (const expectedOrigin of [
      'https://example.fr',
      'https://evilexample.com',
      'https://example.com.attacker.net',
    ]) {
      assert.throws(() => relatedOrigins.assertExpectedOrigins({ rpId, related, expectedOrigin }), invalid);
    }
    assert.throws(() => relatedOrigins.assertExpectedOrigins({ rpId, expectedOrigin: 'http://example.com' }), invalid);
  });
});
