/**
 * Two checks that used to depend on the caller: a flow session's age, and
 * the unsigned fields a provider sends on the callback itself.
 */
import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { startRig, stubProvider, stubHub, CLIENT_ID } from './helpers/rp.js';

let rig;
before(async () => {
  rig = await startRig();
  rig.answers.userinfo = () => ({ sub: 'user-1' });
});
after(() => rig.as.close());

const decode = session => JSON.parse(Buffer.from(session, 'base64url').toString());
const encode = flow => Buffer.from(JSON.stringify(flow)).toString('base64url');

async function callbackWith(oauth, edit) {
  const { session } = await oauth.authorize('idp');
  const flow = decode(session);
  rig.answers.idToken = await rig.signer.mint(
    { iss: rig.as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: flow.nonce },
    { expiresIn: '5m' },
  );
  edit(flow);
  return oauth.callback('idp', { code: 'c', state: flow.state }, { session: encode(flow) });
}

test('a session without a numeric createdAt is expired', async () => {
  const oauth = stubHub(stubProvider(rig.as));
  await assert.rejects(
    callbackWith(oauth, flow => delete flow.createdAt),
    { code: ErrorCode.SESSION_EXPIRED },
  );
  await assert.rejects(
    callbackWith(oauth, flow => (flow.createdAt = String(Date.now()))),
    { code: ErrorCode.SESSION_EXPIRED },
  );
  const { user } = await callbackWith(oauth, () => {});
  assert.equal(user.sub, 'user-1');
});

test('mapCallbackParams fills only name and picture, never the email', async () => {
  const provider = stubProvider(rig.as, {
    mapCallbackParams: () => ({
      email: 'ceo@victim.test',
      emailVerified: true,
      name: 'From Callback',
      picture: 'https://img.test/p.png',
      sub: 'other',
    }),
  });
  const { user, warnings } = await callbackWith(stubHub(provider), () => {});
  assert.equal(user.sub, 'user-1');
  assert.equal(user.email, undefined);
  assert.equal(user.emailVerified, undefined);
  assert.equal(user.name, 'From Callback');
  assert.equal(user.picture, 'https://img.test/p.png');
  assert.deepEqual(warnings, []);
});
