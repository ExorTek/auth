import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { createSessionManager } from '../src/manager.js';
import { resolveManager, bindCookieHelpers } from '../src/middleware/core.js';

const config = { secret: 'k'.repeat(32), ttl: '1h', idleTtl: '30m' };

function fakeResponse(initial) {
  let header = initial;
  return {
    getHeader: () => header,
    setHeader: value => {
      header = value;
    },
  };
}

describe('session middleware resolveManager', () => {
  test('passes an existing manager through', () => {
    const manager = createSessionManager(config);
    assert.equal(resolveManager(manager), manager);
  });

  test('builds a manager from a config', () => {
    assert.equal(typeof resolveManager(config).issue, 'function');
  });
});

describe('session middleware bindCookieHelpers', () => {
  test('setSessionCookie appends to the existing Set-Cookie value', () => {
    const res = fakeResponse('a=1');
    const { setSessionCookie } = bindCookieHelpers(res, {}, {});
    setSessionCookie('b=2');
    assert.deepEqual(res.getHeader(), ['a=1', 'b=2']);
  });

  test('clearSessionCookie writes the header before revoking', async () => {
    const res = fakeResponse(undefined);
    const req = {};
    let headerAtRevoke;
    const sessions = {
      deleteCookie: () => 'sid=; Max-Age=0',
      revoke: async received => {
        assert.equal(received, req);
        headerAtRevoke = res.getHeader();
        throw new Error('store down');
      },
    };
    const { clearSessionCookie } = bindCookieHelpers(res, sessions, req);
    await assert.rejects(clearSessionCookie(), /store down/);
    assert.equal(headerAtRevoke, 'sid=; Max-Age=0');
  });
});
