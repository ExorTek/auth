/**
 * The id_token key resolver: a key-endpoint outage is an upstream failure,
 * not a forged token; a loopback issuer's http jwks_uri works as discovery
 * allows it; a jwks_uri that can never work fails before the redirect.
 */
import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { startRig, stubProvider, stubHub, login } from './helpers/rp.js';

let rig;
before(async () => {
  rig = await startRig();
  rig.answers.userinfo = () => ({ sub: 'user-1' });
});
after(() => rig.as.close());

test('a JWKS endpoint that fails is NETWORK_ERROR (502), and the message names no URL', async () => {
  for (const jwksUri of [`${rig.as.base}/jwks-down`, 'http://127.0.0.1:1/jwks']) {
    const err = await login(rig, stubHub(stubProvider(rig.as, { jwksUri }))).then(
      () => assert.fail('login succeeded'),
      e => e,
    );
    assert.equal(err.code, ErrorCode.NETWORK_ERROR, jwksUri);
    assert.equal(err.status, 502);
    assert.doesNotMatch(err.message, /127\.0\.0\.1|jwks-down/);
    assert.ok(err.cause, 'the resolver error stays as cause');
  }
});

test('an http jwks_uri on a loopback host works without jwksOptions', async () => {
  const { user } = await login(rig, stubHub(stubProvider(rig.as, { jwksOptions: undefined })));
  assert.equal(user.sub, 'user-1');
});

test('a jwks_uri the resolver refuses fails at authorize, before the redirect', async () => {
  const oauth = stubHub(stubProvider(rig.as, { jwksUri: 'http://idp.example/jwks', jwksOptions: undefined }));
  await assert.rejects(oauth.authorize('idp'), { code: ErrorCode.INVALID_ARGUMENT, name: 'OAuth2Error' });
});
