/**
 * The secondary email call (GitHub /user/emails, Bitbucket /user/emails) is
 * optional: a token without the email scope gets an error there, and the
 * login goes on without a verified email.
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

/** An OAuth 2.0 provider with a secondary email endpoint at `emailEndpoint`. */
function emailProvider(emailEndpoint) {
  return stubProvider(rig.as, {
    kind: 'oauth2',
    jwksUri: undefined,
    issuer: undefined,
    emailEndpoint,
    mapUser: raw => {
      const primary = Array.isArray(raw.emails) ? raw.emails.find(e => e.primary) : undefined;
      return primary
        ? { sub: String(raw.id), email: primary.email, emailVerified: primary.verified === true }
        : { sub: String(raw.id), email: raw.email, emailVerified: false };
    },
  });
}

test('an email endpoint that answers with an error gives a login without it, and a warning', async () => {
  rig.answers.userinfo = () => ({ id: 7, email: 'public@x.test' });
  const { user, warnings } = await login(rig, stubHub(emailProvider(`${rig.as.base}/no-such-emails`)), null);
  assert.equal(user.sub, '7');
  assert.equal(user.email, undefined);
  assert.equal(user.unverifiedEmail, 'public@x.test');
  assert.ok(warnings.some(w => w.code === 'EMAIL_UNAVAILABLE'));
  assert.equal(user.raw.emails, undefined);
});

test('a network failure of the email endpoint still fails the login', async () => {
  rig.answers.userinfo = () => ({ id: 7 });
  await assert.rejects(login(rig, stubHub(emailProvider('http://127.0.0.1:1/emails')), null), {
    code: ErrorCode.NETWORK_ERROR,
  });
});

test('the profile and the email calls run at the same time', async () => {
  rig.answers.userinfo = () => ({ id: 7 });
  const realFetch = globalThis.fetch;
  const events = [];
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === '/token') {
      return realFetch(url, init);
    }
    events.push(`>${path}`);
    await new Promise(resolve => setTimeout(resolve, 30));
    events.push(`<${path}`);
    return realFetch(url, init);
  };
  try {
    await login(rig, stubHub(emailProvider(`${rig.as.base}/no-such-emails`)), null);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.deepEqual(events.slice(0, 2).sort(), ['>/no-such-emails', '>/userinfo']);
});
