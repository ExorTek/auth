/**
 * The authorization request URL keeps a query the endpoint already has
 * (RFC 6749 §3.1), and the flow's own parameters always win over it.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createOAuth, defineProvider, ErrorCode } from '../src/index.js';

/** @param {string} authorizationEndpoint */
function hub(authorizationEndpoint) {
  const provider = defineProvider({
    id: 'idp',
    kind: 'oauth2',
    authorizationEndpoint,
    tokenEndpoint: 'https://idp.test/token',
    mapUser: raw => ({ sub: String(raw.id) }),
  });
  return createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [provider({ clientId: 'rp' })],
  });
}

test('an endpoint with a query keeps it next to the flow parameters', async () => {
  const { url } = await hub('https://idp.test/authorize?p=policy_1').authorize('idp');
  const parsed = new URL(url);
  assert.equal(parsed.origin + parsed.pathname, 'https://idp.test/authorize');
  assert.equal(parsed.searchParams.get('p'), 'policy_1');
  assert.equal(parsed.searchParams.get('response_type'), 'code');
  assert.equal(parsed.searchParams.get('client_id'), 'rp');
});

test('a flow parameter in the endpoint query is replaced, not duplicated', async () => {
  const { url } = await hub('https://idp.test/authorize?response_type=token&state=x').authorize('idp');
  const parsed = new URL(url);
  assert.deepEqual(parsed.searchParams.getAll('response_type'), ['code']);
  assert.equal(parsed.searchParams.getAll('state').length, 1);
  assert.notEqual(parsed.searchParams.get('state'), 'x');
});

test('an endpoint with a fragment is refused', async () => {
  await assert.rejects(hub('https://idp.test/authorize#frag').authorize('idp'), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
});
