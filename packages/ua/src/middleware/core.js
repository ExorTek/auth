/**
 * What the Express and Fastify adapters share. They keep only what touches
 * the framework: header writes, decoration and the response.
 */

import { parse } from '../index.js';
import { detectBot } from '../bots.js';

/**
 * @typedef {Object} UAMiddlewareOptions
 * @property {boolean} [clientHints=true]
 * @property {boolean} [sendAcceptCH=true]
 * @property {boolean} [detectBots=true]
 * @property {string} [property='ua']
 * @property {(ua: string) => void} [onUnknown]
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => boolean|void} [onBot]
 * @property {(result: object, req: unknown) => void} [onParsed]
 */

/**
 * @typedef {Object} BotGuardOptions
 * @property {string[]} [allow] — categories to always allow (overrides deny)
 * @property {string[]} [deny] — categories to block
 * @property {boolean} [denyAll=false] — block all detected bots
 * @property {number} [status=403] — HTTP status for blocked requests
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => unknown} [onBlocked]
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => void} [onAllowed]
 */

/**
 * @param {UAMiddlewareOptions} [options]
 */
export function normalizeUaOptions(options) {
  return {
    clientHints: true,
    sendAcceptCH: true,
    detectBots: true,
    property: 'ua',
    ...options,
  };
}

/**
 * Parse one request and run the callbacks in order: `onBot`, `onUnknown`,
 * `onParsed`. A denied request stops after `onBot`.
 *
 * @param {Record<string, any>} headers
 * @param {ReturnType<typeof normalizeUaOptions>} opts
 * @param {unknown} req  Handed to the callbacks.
 */
export function runUa(headers, opts, req) {
  const ua = headers['user-agent'] || '';
  const parsed = parse(ua, {
    headers: opts.clientHints ? headers : undefined,
    clientHints: opts.clientHints,
  });

  const bot = opts.detectBots ? detectBot(ua) : null;
  // Copy the lazy getters rather than spreading them — a spread reads every
  // getter and runs every parser, though most handlers read one field.
  const result = Object.defineProperties({}, Object.getOwnPropertyDescriptors(parsed));
  result.bot = bot;

  if (bot && opts.onBot && opts.onBot(bot, req) === true) {
    return { result, bot, denied: true };
  }

  if (opts.onUnknown && !result.browser.name && !bot) {
    opts.onUnknown(ua);
  }

  if (opts.onParsed) {
    opts.onParsed(result, req);
  }

  return { result, bot, denied: false };
}

/**
 * @param {BotGuardOptions} [options]
 */
export function normalizeBotGuardOptions(options) {
  const opts = { status: 403, ...options };
  return {
    ...opts,
    allowSet: opts.allow ? new Set(opts.allow) : null,
    denySet: opts.deny ? new Set(opts.deny) : null,
  };
}

/**
 * @param {string | undefined} userAgent
 * @param {ReturnType<typeof normalizeBotGuardOptions>} opts
 */
export function runBotGuard(userAgent, opts) {
  const bot = detectBot(userAgent || '');
  if (!bot) {
    return { bot, blocked: false };
  }
  const allowed = opts.allowSet?.has(bot.category);
  const blocked = opts.denyAll ? !allowed : Boolean(opts.denySet?.has(bot.category)) && !allowed;
  return { bot, blocked };
}

/**
 * @param {import('../bots.js').BotInfo} bot
 */
export function botDeniedBody(bot) {
  return { error: 'bot_denied', category: bot.category };
}
