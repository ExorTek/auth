/**
 * createClient forwards clockTolerance to the oauth2 hub, which validates it
 * when createOAuth builds the hub: a bad value fails at construction, not at
 * the first id_token verification. The OAuth2Error is passed through as is.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createClient } from '../src/index.js';

const base = clockTolerance => ({
  issuer: 'https://op.example.test',
  clientId: 'test-client',
  clientSecret: 'shh',
  redirectUri: 'https://app.test/cb',
  clockTolerance,
});

for (const bad of [-5, '-5s', 'abc']) {
  test(`createClient refuses clockTolerance ${JSON.stringify(bad)} at construction`, () => {
    assert.throws(() => createClient(base(bad)), {
      name: 'OAuth2Error',
      code: 'INVALID_ARGUMENT',
      message: /security\.clockTolerance/,
    });
  });
}

for (const good of [0, 30, '30s']) {
  test(`createClient accepts clockTolerance ${JSON.stringify(good)}`, () => {
    assert.doesNotThrow(() => createClient(base(good)));
  });
}
