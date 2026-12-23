import { sliding } from './algorithms/sliding.js';

/**
 * Ready-made limiter for password and one-time-code endpoints: 5 attempts per
 * 15 minutes, sliding window. Key it by the account being tried as well as by
 * client IP — an IP-only key does not stop a distributed guess at one account.
 *
 * Every attempt counts, so call `reset` after a correct password; otherwise a
 * user who signs in five times in a quarter of an hour is locked out:
 *
 *   const login = rateLimit.presets.login({ store })
 *   const verdict = await login.check({ key: `acct:${email}` })
 *   if (!verdict.allowed) return tooManyAttempts(verdict.retryAfter)
 *   if (await passwordOk(email, password)) await login.reset({ key: `acct:${email}` })
 *
 * A key per account lets anyone who knows the account name lock its owner
 * out for the window. That is the price of stopping a distributed guess;
 * pair it with a per-IP layer, `multi({ limiters: [byIp, byAccount],
 * sequential: true })`, so one client cannot burn every account's budget.
 *
 * @param {{
 *   store: import('./index.js').RateLimitStore,
 *   requests?: number,
 *   window?: string | number,
 *   name?: string | false,
 * }} options
 * @returns {import('./index.js').Limiter}
 */
function login(options) {
  return sliding({ requests: 5, window: '15m', name: 'login', ...options });
}

export const presets = Object.freeze({ login });
