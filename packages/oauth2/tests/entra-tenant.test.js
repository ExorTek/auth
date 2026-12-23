/**
 * Entra puts the tenant GUID, lower case, in the id_token `iss`. A pinned
 * tenant must therefore be that GUID; a domain can never match.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { microsoft } from '../src/providers/microsoft.js';
import { azure } from '../src/providers/azure.js';

const GUID = 'abcdef12-2222-3333-4444-555555555555';

test('an upper-case GUID tenant expects the lower-case issuer', () => {
  for (const preset of [microsoft, azure]) {
    const { def } = preset({ clientId: 'c', tenant: GUID.toUpperCase() });
    assert.equal(def.issuer, `https://login.microsoftonline.com/${GUID}/v2.0`);
    assert.equal(def.tokenEndpoint, `https://login.microsoftonline.com/${GUID}/oauth2/v2.0/token`);
  }
});

test('a tenant given as a domain, or as anything but a GUID or a keyword, is refused', () => {
  for (const tenant of ['contoso.example', 'contoso.onmicrosoft.com', 'not-a-guid', '']) {
    assert.throws(() => microsoft({ clientId: 'c', tenant }), { code: ErrorCode.INVALID_ARGUMENT }, tenant);
  }
});

test('the multi-tenant keywords stay accepted', () => {
  for (const tenant of ['common', 'organizations', 'consumers']) {
    assert.equal(typeof microsoft({ clientId: 'c', tenant }).def.issuer, 'function');
  }
  assert.equal(typeof microsoft({ clientId: 'c' }).def.issuer, 'function');
});
