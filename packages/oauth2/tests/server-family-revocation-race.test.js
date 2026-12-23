/**
 * A family revocation that overlaps a rotation or a code redemption must
 * leave no working refresh token, whatever order the store writes land in.
 * The stores here are deliberately non-atomic (as a networked store is):
 * a gate holds a write so the revocation runs in the gap.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode, post, body } from './helpers/server.js';
import { createRevocationStore } from '../src/server/stores.js';

const APP = { client_id: 'app', client_secret: 's3cret-value-strong' };

function gate() {
  let open;
  let arrive;
  const opened = new Promise(resolve => {
    open = resolve;
  });
  // Settles when the held write is reached.
  const reached = new Promise(resolve => {
    arrive = resolve;
  });
  return { opened, open, reached, arrive };
}

/**
 * A refresh store whose writes are separate steps. `holdNextSave` pauses the
 * next `save` (a first mint) and `holdNextSuccessor` pauses the successor
 * write of the next `rotate`, after the presented token was claimed.
 */
function steppedRefreshStore() {
  const records = new Map();
  const holds = { save: undefined, successor: undefined };
  return {
    holdNextSave() {
      holds.save = gate();
      return holds.save;
    },
    holdNextSuccessor() {
      holds.successor = gate();
      return holds.successor;
    },
    async save(record) {
      const hold = holds.save;
      holds.save = undefined;
      if (hold) {
        hold.arrive();
        await hold.opened;
      }
      records.set(record.token, { ...record });
    },
    async get(token) {
      const record = records.get(token);
      return record ? { ...record } : null;
    },
    async rotate(oldToken, next) {
      const old = records.get(oldToken);
      if (!old || old.used || old.revoked) {
        return false;
      }
      old.used = true;
      const hold = holds.successor;
      holds.successor = undefined;
      if (hold) {
        hold.arrive();
        await hold.opened;
      }
      records.set(next.token, { ...next });
      return true;
    },
    async revokeFamily(familyId) {
      for (const record of records.values()) {
        if (record.familyId === familyId) {
          record.used = true;
          record.revoked = true;
        }
      }
    },
  };
}

async function issueTokens(server) {
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read' });
  return body(
    await server.token(
      post({
        ...APP,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
}

const refresh = (server, token) => server.token(post({ ...APP, grant_type: 'refresh_token', refresh_token: token }));

const introspect = async (server, token) =>
  body(await server.introspect(post({ ...APP, token, token_type_hint: 'refresh_token' })));

test('a rotation in flight while the family is revoked leaves no working refresh token', async () => {
  const refreshStore = steppedRefreshStore();
  const { server } = buildServer({ stores: { refresh: refreshStore, revocation: createRevocationStore() } });
  const first = await issueTokens(server);

  const hold = refreshStore.holdNextSuccessor();
  const rotating = refresh(server, first.refresh_token);
  // The presented token is claimed; its successor is not written yet.
  await hold.reached;
  assert.equal((await server.revoke(post({ ...APP, token: first.refresh_token }))).status, 200);
  hold.open();

  const rotated = await rotating;
  if (rotated.status !== 200) {
    assert.equal(body(rotated).error, 'invalid_grant');
    return;
  }
  const successor = body(rotated).refresh_token;
  const res = await refresh(server, successor);
  assert.equal(res.status, 400, 'the successor written after the revocation must not refresh');
  assert.equal(body(res).error, 'invalid_grant');
  assert.equal((await introspect(server, successor)).active, false);
});

test('a code redemption in flight while a replay burns the family leaves no working refresh token', async () => {
  const refreshStore = steppedRefreshStore();
  const { server } = buildServer({ stores: { refresh: refreshStore, revocation: createRevocationStore() } });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read' });
  const redeem = () =>
    server.token(
      post({
        ...APP,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
      }),
    );

  const hold = refreshStore.holdNextSave();
  const winning = redeem();
  // The winner has claimed the code; its refresh token is not written yet.
  await hold.reached;
  const replay = await redeem();
  assert.equal(body(replay).error, 'invalid_grant');
  hold.open();

  const won = body(await winning);
  assert.ok(won.refresh_token);
  const res = await refresh(server, won.refresh_token);
  assert.equal(res.status, 400, 'the refresh token minted after the replay must not refresh');
  assert.equal(body(res).error, 'invalid_grant');
  assert.equal((await introspect(server, won.refresh_token)).active, false);
});
