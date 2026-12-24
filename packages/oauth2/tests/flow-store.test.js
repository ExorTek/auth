/**
 * The RP flow store: only a store that expires entries is taken, it is
 * written only when the session is not carried elsewhere, and a web login
 * with neither a cookie secret nor a store is refused before the redirect.
 */
import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { createLoginFlow } from '../src/middleware/core.js';
import { startRig, stubProvider, stubHub, CLIENT_ID } from './helpers/rp.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

let rig;
before(async () => {
  rig = await startRig();
  rig.answers.userinfo = () => ({ sub: 'user-1' });
});
after(() => rig.as.close());

/** A store that honours ttlMs, recording its entries. */
function ttlStore() {
  const entries = new Map();
  return {
    entries,
    set: (key, value, ttlMs) => entries.set(key, { value, ttlMs }),
    get: key => entries.get(key)?.value,
    delete: key => entries.delete(key),
  };
}

test('a Map is refused as flow store: it never expires its entries', () => {
  assert.throws(() => stubHub(stubProvider(rig.as), { store: new Map() }), {
    code: ErrorCode.INVALID_ARGUMENT,
    message: /expire/,
  });
});

test('the hub says whether it has a store', () => {
  assert.equal(stubHub(stubProvider(rig.as)).hasStore, false);
  assert.equal(stubHub(stubProvider(rig.as), { store: ttlStore() }).hasStore, true);
});

test('authorize({ persist: false }) does not write the store', async () => {
  const store = ttlStore();
  const oauth = stubHub(stubProvider(rig.as), { store });
  await oauth.authorize('idp', { persist: false });
  assert.equal(store.entries.size, 0);
  await oauth.authorize('idp');
  assert.equal(store.entries.size, 1);
});

test('a callback that brings its own session removes a stored copy', async () => {
  const store = ttlStore();
  const oauth = stubHub(stubProvider(rig.as), { store });
  const { session } = await oauth.authorize('idp');
  const flow = JSON.parse(Buffer.from(session, 'base64url').toString());
  rig.answers.idToken = await rig.signer.mint(
    { iss: rig.as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: flow.nonce },
    { expiresIn: '5m' },
  );
  await oauth.callback('idp', { code: 'c', state: flow.state }, { session });
  assert.equal(store.entries.size, 0);
});

test('cookie and api mode leave a hub store empty', async () => {
  for (const config of [{ cookie: { secret: SECRET } }, { mode: 'api', secret: SECRET }]) {
    const store = ttlStore();
    const flow = createLoginFlow({ oauth: stubHub(stubProvider(rig.as), { store }), ...config });
    const started = await flow.start({ provider: 'idp' });
    assert.notEqual(started.type, 'error', String(started.error));
    assert.equal(store.entries.size, 0, JSON.stringify(config));
  }
});

test('store mode still writes the store, with the hub max age as ttl', async () => {
  const store = ttlStore();
  const flow = createLoginFlow({ oauth: stubHub(stubProvider(rig.as), { store }) });
  await flow.start({ provider: 'idp' });
  assert.equal(store.entries.size, 1);
  assert.equal([...store.entries.values()][0].ttlMs, 600_000);
});

test('web mode with neither cookie.secret nor a store is refused at construction', () => {
  assert.throws(() => createLoginFlow({ oauth: stubHub(stubProvider(rig.as)) }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
});

test('web mode with a top-level secret instead of cookie.secret is refused', () => {
  assert.throws(
    () => createLoginFlow({ oauth: stubHub(stubProvider(rig.as), { store: ttlStore() }), secret: SECRET }),
    {
      code: ErrorCode.INVALID_ARGUMENT,
      message: /cookie\.secret/,
    },
  );
});

/** A store with an atomic `consume`, counting its calls. */
function consumeStore() {
  const store = ttlStore();
  store.consumed = 0;
  store.deleted = 0;
  store.delete = key => {
    store.deleted++;
    return store.entries.delete(key);
  };
  store.consume = async key => {
    const value = store.entries.get(key)?.value;
    store.entries.delete(key);
    store.consumed++;
    return value;
  };
  return store;
}

async function startFlow(oauth, binding) {
  const { session, url } = await oauth.authorize('idp', { sessionBinding: binding });
  const flow = JSON.parse(Buffer.from(session, 'base64url').toString());
  rig.answers.idToken = await rig.signer.mint(
    { iss: rig.as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: flow.nonce },
    { expiresIn: '5m' },
  );
  return { flow, url };
}

test('with consume, two concurrent callbacks with one state: exactly one wins', async () => {
  const store = consumeStore();
  const oauth = stubHub(stubProvider(rig.as), { store });
  const { flow } = await startFlow(oauth, 'bind');
  const attempt = () => oauth.callback('idp', { code: 'c', state: flow.state }, { sessionBinding: 'bind' });
  const results = await Promise.allSettled([attempt(), attempt()]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  const lost = results.find(r => r.status === 'rejected');
  assert.equal(lost.reason.code, ErrorCode.STATE_MISMATCH);
  assert.equal(store.deleted, 0);
  assert.equal(store.entries.size, 0);
});

test('a store with only set / get / delete still works, and a replay fails', async () => {
  const store = ttlStore();
  const oauth = stubHub(stubProvider(rig.as), { store });
  const { flow } = await startFlow(oauth, 'bind');
  const query = { code: 'c', state: flow.state };
  const { user } = await oauth.callback('idp', query, { sessionBinding: 'bind' });
  assert.ok(user);
  assert.equal(store.entries.size, 0);
  await assert.rejects(oauth.callback('idp', query, { sessionBinding: 'bind' }), {
    code: ErrorCode.STATE_MISMATCH,
  });
});

test('a callback from another browser does not burn the flow of a consume store', async () => {
  const store = consumeStore();
  const oauth = stubHub(stubProvider(rig.as), { store });
  const { flow } = await startFlow(oauth, 'bind');
  await assert.rejects(oauth.callback('idp', { code: 'c', state: flow.state }, { sessionBinding: 'other' }));
  assert.equal(store.consumed, 0);
  assert.equal(store.entries.size, 1);
});
