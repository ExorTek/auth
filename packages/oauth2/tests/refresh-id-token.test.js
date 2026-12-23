/**
 * An id_token in a refresh response is verified like the one at login
 * (OIDC Core §12.2): the OP's signature, iss and aud, and, when the caller
 * names it, the same sub as the original login.
 */
import assert from 'node:assert/strict';
import { after, test } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { CLIENT_ID, startRig, stubHub, stubProvider } from './helpers/rp.js';
import { makeSigner } from '@exortek/shared/test-helpers/oidc-stub';

const rig = await startRig();
after(() => rig.as.close());
const oauth = stubHub(stubProvider(rig.as));
const intruder = await makeSigner();

/** The OP answers a refresh with `idToken`. */
const answer = idToken => {
  rig.answers.token = () => ({ access_token: 'at-2', token_type: 'Bearer', id_token: idToken });
};
const mint = (claims = {}, signer = rig.signer) =>
  signer.mint({ iss: rig.as.issuer, sub: 'user-1', aud: CLIENT_ID, ...claims }, { expiresIn: '5m' });

test('a genuine id_token passes, and the same sub passes the sub check', async () => {
  answer(await mint());
  assert.equal((await oauth.refresh('idp', 'rt')).access_token, 'at-2');
  assert.equal((await oauth.refresh('idp', 'rt', { sub: 'user-1' })).access_token, 'at-2');
});

test('an id_token for another user is refused when the sub is named', async () => {
  answer(await mint({ sub: 'user-2' }));
  await assert.rejects(oauth.refresh('idp', 'rt', { sub: 'user-1' }), { code: ErrorCode.SUB_MISMATCH });
});

test('an id_token for another client, from another issuer or with a foreign key is refused', async () => {
  for (const idToken of [
    await mint({ aud: 'someone-else' }),
    await mint({ iss: 'https://evil.test' }),
    await mint({}, intruder),
  ]) {
    answer(idToken);
    await assert.rejects(oauth.refresh('idp', 'rt'));
  }
});

test('a refresh answer without an id_token still passes', async () => {
  rig.answers.token = () => ({ access_token: 'at-3', token_type: 'Bearer' });
  assert.equal((await oauth.refresh('idp', 'rt', { sub: 'user-1' })).access_token, 'at-3');
});
