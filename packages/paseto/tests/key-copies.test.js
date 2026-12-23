/**
 * A `PasetoKey` from another copy of this package (the CJS build next to the
 * ESM one in one process, or a second installed version) is still a key: the
 * API accepts it by its brand and re-reads its bytes, instead of refusing it as
 * "not a PasetoKey". Loads the built `dist/` by package name (`yarn build`
 * first), since the two copies only exist there.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

import * as esm from '@exortek/paseto';
import { create as createTokenPair } from '@exortek/paseto/token-pair';
import { createStore } from '@exortek/paseto/stores';

const cjs = createRequire(import.meta.url)('@exortek/paseto');

test('the ESM and CJS builds are two copies of the class', () => {
  assert.notEqual(esm.PasetoKey, cjs.PasetoKey);
});

test('a key from the other copy is an instance of PasetoKey', () => {
  const local = cjs.generateKey();
  assert.equal(local instanceof esm.PasetoKey, true);
  assert.equal(esm.generateKey() instanceof cjs.PasetoKey, true);
});

test('sign / verify take keys from the other copy', () => {
  const { secretKey, publicKey } = cjs.generateKeyPair();
  const token = esm.sign({ sub: 'u1' }, secretKey, { expiresIn: '1h' });
  assert.equal(esm.verify(token, publicKey).sub, 'u1');
  assert.equal(cjs.verify(token, esm.keys.public(publicKey.export())).sub, 'u1');
});

test('encrypt / decrypt take keys from the other copy', () => {
  const key = cjs.generateKey();
  const token = esm.encrypt({ sub: 'u2' }, key, { expiresIn: '1h' });
  assert.equal(cjs.decrypt(token, key).sub, 'u2');
  assert.equal(esm.decrypt(token, key).sub, 'u2');
});

test('a key from the other copy keeps its purpose', () => {
  const { publicKey } = cjs.generateKeyPair();
  assert.throws(
    () => esm.encrypt({ sub: 'u3' }, publicKey),
    err => err instanceof esm.PasetoError && err.code === 'INVALID_KEY_PURPOSE',
  );
});

test('token pairs take keys from the other copy', async () => {
  const store = createStore('memory');
  const access = cjs.generateKey();
  const pair = await createTokenPair(
    { userId: 1 },
    {
      secret: { access, refresh: cjs.generateKey() },
      access: { expiresIn: '15m' },
      refresh: { expiresIn: '7d', opaque: false, store },
    },
  );
  assert.equal(esm.decrypt(pair.accessToken, access).userId, 1);
  store._stop();
});

test('a refresh key equal to the access key is refused across copies too', async () => {
  const store = createStore('memory');
  const access = esm.generateKey();
  await assert.rejects(
    createTokenPair(
      { userId: 1 },
      {
        secret: { access, refresh: cjs.keys.local(access.export()) },
        access: { expiresIn: '15m' },
        refresh: { expiresIn: '7d', opaque: false, store },
      },
    ),
    { code: 'INVALID_ARGUMENT' },
  );
  store._stop();
});

test('a look-alike without the brand is still refused', () => {
  const key = esm.generateKey();
  const lookAlike = { version: 'v4', purpose: 'local', export: () => key.export() };
  assert.equal(lookAlike instanceof esm.PasetoKey, false);
  assert.throws(
    () => esm.encrypt({ sub: 'u4' }, lookAlike),
    err => err instanceof esm.PasetoError && err.code === 'INVALID_KEY_PURPOSE',
  );
});
