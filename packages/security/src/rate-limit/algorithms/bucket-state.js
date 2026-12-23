/**
 * Bucket state is one compact string per key, `"<amount*1000>|<updatedAt>"`,
 * where the amount is the tokens left (`tokenBucket`) or the fill level
 * (`leakyBucket`). Shared by the algorithm and the stores that implement
 * `takeToken`, so both read and write the same format.
 */

/**
 * @param {number} amount
 * @param {number} updatedAt
 * @returns {string}
 */
export function encodeBucketState(amount, updatedAt) {
  return `${Math.round(amount * 1000)}|${updatedAt}`;
}

/**
 * @param {unknown} raw
 * @returns {{ amount: number, updatedAt: number } | null}
 */
export function decodeBucketState(raw) {
  const s = String(raw);
  const bar = s.indexOf('|');
  if (bar <= 0) {
    return null;
  }
  const milli = Number(s.slice(0, bar));
  const updatedAt = Number(s.slice(bar + 1));
  if (!Number.isFinite(milli) || !Number.isFinite(updatedAt)) {
    return null;
  }
  return { amount: milli / 1000, updatedAt };
}

/**
 * Refill from the stored state and spend one token if there is one.
 *
 * @param {unknown} rawState  Stored state, or `null` / `undefined` for a fresh bucket.
 * @param {import('../index.js').TakeTokenParams} params
 * @returns {{ allowed: boolean, tokens: number, state: string | null }}
 *   `state` is the string to write, `null` on a denial (nothing to write).
 */
export function spendToken(rawState, { capacity, ratePerSec, now, leaky }) {
  let tokens = capacity;
  let updatedAt = now;
  const parsed = rawState === null || rawState === undefined ? null : decodeBucketState(rawState);
  if (parsed) {
    tokens = leaky ? capacity - parsed.amount : parsed.amount;
    updatedAt = parsed.updatedAt;
  }
  tokens = Math.min(capacity, tokens + Math.max(0, (now - updatedAt) / 1000) * ratePerSec);
  if (tokens < 1) {
    return { allowed: false, tokens, state: null };
  }
  tokens -= 1;
  return { allowed: true, tokens, state: encodeBucketState(leaky ? capacity - tokens : tokens, now) };
}
