import { hmac } from '@exortek/shared/hmac';
import { isArray, isBuffer, isString } from '@exortek/shared/predicates';
import { timingSafeEqual } from '@exortek/shared/timing-safe';

import { invalidArgument } from '../internal/guards.js';

/**
 * A webhook HMAC key must actually be a key: a non-empty string or Buffer.
 * `Buffer.alloc(0)` is truthy, so a bare `!secret` check let an empty key
 * through — and an HMAC under an empty key is forgeable by anyone.
 *
 * @param {unknown} secret
 * @returns {boolean}
 */
function isNonEmptySecret(secret) {
  return (isString(secret) || isBuffer(secret)) && secret.length > 0;
}

/**
 * Verify a webhook payload against an HMAC signature (constant-time).
 *
 * `signatureHeader` may be the plain hex digest OR a scheme-prefixed
 * variant like `sha256=<hex>` (GitHub convention). Multiple
 * comma-separated candidates are accepted, and any candidate that
 * matches wins.
 *
 * For Stripe-style timestamped envelopes (`t=<ts>,v1=<hex>`) use
 * {@link webhookVerifyStripe} — those need a replay-tolerance window
 * this helper deliberately does not enforce.
 *
 * @param {string | Buffer} payload    Raw request body — DO NOT stringify JSON first.
 * @param {string} signatureHeader     Value from the incoming signature header.
 * @param {string | Buffer} secret     Shared secret (32 bytes minimum recommended).
 * @param {{ algorithm?: 'sha256' | 'sha512' }} [options]
 *   `algorithm` — HMAC hash. Restricted to `sha256` (default) and
 *   `sha512`; anything else throws. Weaker hashes (`sha1`) are
 *   deliberately not accepted even though `node:crypto` supports them.
 * @returns {boolean}
 */
export function webhookVerify(payload, signatureHeader, secret, options = {}) {
  if (!isString(signatureHeader) || signatureHeader.length === 0) {
    return false;
  }
  if (!isNonEmptySecret(secret)) {
    throw invalidArgument('webhookVerify.secret must be a non-empty string or Buffer');
  }
  const algorithm = options.algorithm ?? 'sha256';
  if (algorithm !== 'sha256' && algorithm !== 'sha512') {
    throw invalidArgument(
      `webhookVerify.options.algorithm must be 'sha256' or 'sha512'; got ${JSON.stringify(algorithm)}. Weaker hashes are deliberately rejected — request a stronger scheme from the webhook provider if you're stuck on one.`,
    );
  }
  const expected = /** @type {Buffer} */ (hmac(algorithm, secret, payload));

  // Collect every plausible candidate. `sha256=<hex>,v1=<hex>` shapes are
  // common enough that a naïve equality check would miss them.
  const candidates = [];
  for (const raw of signatureHeader.split(',')) {
    const trimmed = raw.trim();
    if (!trimmed) {
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      candidates.push(trimmed.slice(eq + 1));
    }
    candidates.push(trimmed);
  }
  for (const cand of candidates) {
    if (!/^[0-9a-fA-F]+$/.test(cand)) {
      continue;
    }
    let actual;
    try {
      actual = Buffer.from(cand, 'hex');
    } catch {
      continue;
    }
    if (timingSafeEqual(actual, expected)) {
      return true;
    }
  }
  return false;
}

/**
 * Verify a Stripe-style timestamped webhook envelope (constant-time
 * HMAC + replay-tolerance window).
 *
 * The header is a comma-separated list of `key=value` pairs:
 *
 *   `t=1614265636,v1=<hex>,v0=<hex>`
 *
 * where `t` is a Unix timestamp in **seconds**, `v1` is the HMAC-SHA-256
 * of `${t}.${payload}` (Stripe's current scheme, and what this helper
 * checks), and `v0` is the legacy scheme (this helper ignores it).
 * Multiple `v1=<hex>` entries are accepted — Stripe rotates secrets by
 * signing with several at once.
 *
 * The signature check is timing-safe; a stale timestamp fails without
 * running the HMAC compare (freshness gates freshness, not signature
 * validity).
 *
 * @param {string | Buffer} payload    Raw request body — DO NOT stringify JSON first.
 * @param {string} signatureHeader     Stripe's `Stripe-Signature` header value.
 * @param {string | Buffer | Array<string | Buffer>} secret
 *   Endpoint signing secret (or array of secrets for rotation). Any
 *   candidate that matches wins.
 * @param {{ tolerance?: number, now?: number }} [options]
 *   `tolerance` — allowed clock skew in **seconds**. Default 300s
 *   (Stripe's own recommendation). Both past and future skew are
 *   checked so a clock drift on either side rejects the same way.
 *   `now` — override for tests. Unix seconds.
 * @returns {boolean}
 */
export function webhookVerifyStripe(payload, signatureHeader, secret, options = {}) {
  if (!isString(signatureHeader) || signatureHeader.length === 0) {
    return false;
  }
  const secrets = isArray(secret) ? secret : [secret];
  if (secrets.length === 0) {
    throw invalidArgument('webhookVerifyStripe.secret must be a non-empty string / Buffer, or a non-empty array');
  }
  for (const s of secrets) {
    if (!isNonEmptySecret(s)) {
      throw invalidArgument('webhookVerifyStripe.secret entries must be non-empty strings or Buffers');
    }
  }
  const tolerance = options.tolerance ?? 300;
  if (typeof tolerance !== 'number' || !Number.isFinite(tolerance) || tolerance <= 0) {
    throw invalidArgument(`webhookVerifyStripe.options.tolerance must be a positive finite number; got ${tolerance}`);
  }

  // Parse the envelope. `t` and `v1` are what matter; unknown keys and
  // legacy `v0` are ignored.
  let timestamp = null;
  const signatures = [];
  for (const raw of signatureHeader.split(',')) {
    const trimmed = raw.trim();
    if (!trimmed) {
      continue;
    }
    const eq = trimmed.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eq);
    const value = trimmed.slice(eq + 1);
    if (key === 't' && /^\d+$/.test(value)) {
      timestamp = Number(value);
    } else if (key === 'v1' && /^[0-9a-fA-F]+$/.test(value)) {
      signatures.push(value);
    }
  }
  if (timestamp === null || signatures.length === 0) {
    return false;
  }
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > tolerance) {
    return false;
  }

  // Signed payload is `${t}.${body}` — same for every candidate secret.
  const signedPayload = Buffer.concat([
    Buffer.from(`${timestamp}.`, 'utf8'),
    isBuffer(payload) ? payload : Buffer.from(payload, 'utf8'),
  ]);
  for (const s of secrets) {
    const expected = /** @type {Buffer} */ (hmac('sha256', s, signedPayload));
    for (const sig of signatures) {
      let actual;
      try {
        actual = Buffer.from(sig, 'hex');
      } catch {
        continue;
      }
      if (timingSafeEqual(actual, expected)) {
        return true;
      }
    }
  }
  return false;
}
