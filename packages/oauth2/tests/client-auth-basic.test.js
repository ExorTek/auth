/**
 * RFC 6749 §2.3.1: the RP's HTTP Basic credentials are form-urlencoded
 * before base64, so the authorization server's decoder round-trips them.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { applyClientAuth } from '../src/flow/client-auth.js';
import { parseBasicAuthorization } from '../src/server/request.js';

test('basic client auth round-trips ids and secrets with reserved characters', () => {
  for (const [id, secret] of [
    ['app:1', 's3:cret+with space/%é!*'],
    ['plain', 'plain'],
  ]) {
    const provider = {
      clientId: id,
      clientSecret: secret,
      def: { clientAuth: 'basic' },
    };
    const { headers } = applyClientAuth(provider, {});
    assert.deepEqual(parseBasicAuthorization(headers.authorization), { clientId: id, clientSecret: secret });
  }
});
