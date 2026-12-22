/**
 * Behaviour every memory and Redis store shares, so code written against one
 * works against the other. Not part of any published bundle.
 */

import assert from 'node:assert/strict';

/**
 * A store never aliases caller objects: what was `put` and what `get` hands
 * back can be mutated without changing the stored record. Redis gets this from
 * serialisation; a memory store has to copy both ways.
 *
 * @param {object} io
 * @param {(data: object) => unknown} io.put  Store a record carrying `data`
 *   in one of its nested fields.
 * @param {() => object | Promise<object>} io.get  Read that record's field back.
 */
export async function assertStoreIsolation({ put, get }) {
  const data = { list: [1], empty: [] };
  await put(data);
  data.list.push(2);

  const first = await get();
  assert.deepEqual(first, { list: [1], empty: [] }, 'mutating the put input changed the stored record');
  first.list.push(3);
  assert.deepEqual(await get(), { list: [1], empty: [] }, 'mutating a get result changed the stored record');
}
