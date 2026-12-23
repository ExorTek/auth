/**
 * OIDC Core §5.3.2: the UserInfo `sub` MUST be present and MUST equal the
 * id_token `sub`; otherwise the UserInfo values MUST NOT be used.
 */
import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { startRig, stubProvider, stubHub, login } from './helpers/rp.js';

let rig;
before(async () => {
  rig = await startRig();
});
after(() => rig.as.close());

test('a UserInfo response without sub is refused, not merged', async () => {
  rig.answers.userinfo = () => ({ email: 'ceo@victim.test', email_verified: true });
  await assert.rejects(login(rig, stubHub(stubProvider(rig.as))), { code: ErrorCode.SUB_MISMATCH });
});

test('a UserInfo sub that is not a string is refused', async () => {
  for (const sub of [123, '', null, ['user-1']]) {
    rig.answers.userinfo = () => ({ sub, email: 'ceo@victim.test' });
    await assert.rejects(login(rig, stubHub(stubProvider(rig.as))), { code: ErrorCode.SUB_MISMATCH }, String(sub));
  }
});

test('a UserInfo sub equal to the id_token sub is merged', async () => {
  rig.answers.userinfo = () => ({ sub: 'user-1', email: 'u@idp.test', email_verified: true });
  const { user, userinfo } = await login(rig, stubHub(stubProvider(rig.as)));
  assert.equal(user.sub, 'user-1');
  assert.equal(user.email, 'u@idp.test');
  assert.equal(userinfo.email, 'u@idp.test');
});

test('an OAuth 2.0 provider (no id_token) keeps its profile without sub', async () => {
  rig.answers.userinfo = () => ({ id: 42, login: 'octo' });
  const provider = stubProvider(rig.as, {
    kind: 'oauth2',
    jwksUri: undefined,
    issuer: undefined,
    mapUser: raw => ({ sub: String(raw.id) }),
  });
  const { user } = await login(rig, stubHub(provider), null);
  assert.equal(user.sub, '42');
});
