import { sliding } from './algorithms/sliding.js';

/**
 * Ready-made limiter for password and one-time-code endpoints: 5 attempts per
 * 15 minutes, sliding window. Key it by the account being tried as well as by
 * client IP — an IP-only key does not stop a distributed guess at one account.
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
