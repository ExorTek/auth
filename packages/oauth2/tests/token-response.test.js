/**
 * Token endpoint answers are checked before they are used: RFC 6749 §5.1
 * makes token_type REQUIRED and §7.1 says a client MUST NOT use a token whose
 * type it does not understand; a 200 that carries `error` is an error.
 */
import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { startRig, stubProvider, stubHub, login } from './helpers/rp.js';

let rig;
before(async () => {
  rig = await startRig();
});
after(() => {
  rig.answers.token = undefined;
  return rig.as.close();
});

/** An OAuth 2.0 provider with a revocation endpoint on the token route. */
const plain = () =>
  stubProvider(rig.as, {
    kind: 'oauth2',
    jwksUri: undefined,
    issuer: undefined,
    revocationEndpoint: `${rig.as.base}/token`,
    mapUser: raw => ({ sub: String(raw.id) }),
  });

test('a token type other than bearer is refused', async () => {
  rig.answers.userinfo = () => ({ id: 1 });
  for (const token_type of ['mac', 'DPoP', 'N_A', 7]) {
    rig.answers.token = () => ({ access_token: 'at', token_type });
    await assert.rejects(
      login(rig, stubHub(plain()), null),
      { code: ErrorCode.TOKEN_EXCHANGE_FAILED },
      String(token_type),
    );
  }
});

test('bearer in any case is accepted; a missing token_type is bearer with a warning', async () => {
  rig.answers.userinfo = () => ({ id: 1 });
  rig.answers.token = () => ({ access_token: 'at', token_type: 'bearer' });
  const ok = await login(rig, stubHub(plain()), null);
  assert.deepEqual(ok.warnings, []);

  rig.answers.token = () => ({ access_token: 'at' });
  const missing = await login(rig, stubHub(plain()), null);
  assert.equal(missing.user.sub, '1');
  assert.ok(missing.warnings.some(w => w.code === 'TOKEN_TYPE_MISSING'));
});

test('refresh() rejects a 200 answer that carries an error', async () => {
  rig.answers.token = () => ({ error: 'invalid_grant' });
  await assert.rejects(stubHub(plain()).refresh('idp', 'rt'), err => {
    assert.equal(err.code, ErrorCode.TOKEN_EXCHANGE_FAILED);
    assert.equal(err.details.error, 'invalid_grant');
    return true;
  });
});

test('refresh() rejects an answer without an access token or of another type', async () => {
  for (const answer of [[], {}, { access_token: 'at', token_type: 'mac' }]) {
    rig.answers.token = () => answer;
    await assert.rejects(
      stubHub(plain()).refresh('idp', 'rt'),
      { code: ErrorCode.TOKEN_EXCHANGE_FAILED },
      JSON.stringify(answer),
    );
  }
  rig.answers.token = () => ({ access_token: 'at-2', token_type: 'Bearer', refresh_token: 'rt-2' });
  assert.equal((await stubHub(plain()).refresh('idp', 'rt')).access_token, 'at-2');
});

test('revoke() rejects a 200 answer that carries an error, or an array', async () => {
  for (const answer of [{ error: 'unsupported_token_type' }, []]) {
    rig.answers.token = () => answer;
    await assert.rejects(
      stubHub(plain()).revoke('idp', 'rt'),
      { code: ErrorCode.TOKEN_EXCHANGE_FAILED },
      JSON.stringify(answer),
    );
  }
  rig.answers.token = () => ({});
  await stubHub(plain()).revoke('idp', 'rt');
});
