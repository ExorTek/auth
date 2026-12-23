/**
 * What the Express and Fastify adapters share. They keep only what touches
 * the framework: header writes, decoration and the response.
 */

import { readRequestIp } from '@exortek/shared/ip';
import { isArray, isInteger, isString } from '@exortek/shared/predicates';

import { ACCEPT_CH, parse } from '../index.js';
import { detectBot } from '../bots.js';
import { BOT_CATEGORY, CH_UA, CH_UA_MOBILE, CH_UA_PLATFORM } from '../internal/constants.js';
import {
  assertBoolean,
  assertFunction,
  assertOptionalNonEmptyString,
  assertOptionalObject,
  invalidArgument,
} from '../internal/guards.js';
import { createCrawlerVerifier } from '../internal/verify-crawler.js';

// Chromium sends these unasked, so varying on them costs a cache little.
const LOW_ENTROPY_HINTS = [CH_UA, CH_UA_MOBILE, CH_UA_PLATFORM];

/**
 * @typedef {Object} UAMiddlewareOptions
 * @property {boolean} [clientHints=true]
 * @property {boolean} [sendAcceptCH=true]
 * @property {boolean} [detectBots=true]
 * @property {string} [attach='ua'] - request property that receives the result
 * @property {string} [property] - alias of `attach`, kept for compatibility
 * @property {'all' | string[]} [hints] - Client Hints to ask for, vary on and parse. Default: the
 *   low-entropy `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`
 * @property {(ua: string) => void} [onUnknown]
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => boolean|void} [onBot]
 * @property {(result: object, req: unknown) => void} [onParsed]
 */

/**
 * @typedef {Object} BotGuardOptions
 * @property {string[]} [allow] - `BOT_CATEGORY` values to always allow (overrides deny); any other name throws
 * @property {string[]} [deny] - `BOT_CATEGORY` values to block; any other name throws
 * @property {boolean} [denyAll=false] - block all detected bots
 * @property {number} [status=403] - HTTP status for blocked requests
 * @property {true | import('../internal/verify-crawler.js').VerifyOptions} [verify] - check claimed search-engine
 *   crawlers by forward-confirmed reverse DNS; impostors are blocked. Off by default
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => unknown} [onBlocked]
 * @property {(bot: import('../bots.js').BotInfo, req: unknown) => void} [onAllowed]
 */

/**
 * @param {object} options
 * @param {string} path
 * @param {string[]} names
 * @param {(value: unknown, name: string) => void} assert
 */
function assertEach(options, path, names, assert) {
  for (const name of names) {
    const value = /** @type {Record<string, unknown>} */ (options)[name];
    if (value !== undefined) {
      assert(value, `${path}.${name}`);
    }
  }
}

// The names become `Accept-CH` and `Vary` values: each must be a header name.
const HTTP_TOKEN = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/i;
// `attach` names a property set on the request.
const RESERVED_PROPERTIES = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * @param {UAMiddlewareOptions} [options]
 */
export function normalizeUaOptions(options) {
  const path = 'uaMiddleware.options';
  assertOptionalObject(options, path);
  if (options) {
    assertEach(options, path, ['clientHints', 'sendAcceptCH', 'detectBots'], assertBoolean);
    assertEach(options, path, ['onUnknown', 'onBot', 'onParsed'], assertFunction);
    for (const name of ['attach', 'property']) {
      const value = /** @type {Record<string, unknown>} */ (options)[name];
      assertOptionalNonEmptyString(value, `${path}.${name}`);
      if (RESERVED_PROPERTIES.has(/** @type {string} */ (value))) {
        throw invalidArgument(`${path}.${name} must not be ${String(value)}`);
      }
    }
  }
  const opts = {
    clientHints: true,
    sendAcceptCH: true,
    detectBots: true,
    ...options,
  };
  const attach = opts.attach ?? opts.property ?? 'ua';
  const hints = resolveHints(opts.hints);
  return { ...opts, attach, hints, hintsValue: hints.join(', ') };
}

/**
 * @param {unknown} hints
 * @returns {string[]}  Lower-cased header names.
 */
function resolveHints(hints) {
  if (hints === undefined) {
    return LOW_ENTROPY_HINTS;
  }
  if (hints === 'all') {
    return ACCEPT_CH.split(', ');
  }
  if (!isArray(hints) || !hints.every(name => isString(name) && HTTP_TOKEN.test(name))) {
    throw invalidArgument("uaMiddleware.options.hints must be 'all' or an array of header names");
  }
  return hints.map(name => name.toLowerCase());
}

/**
 * When the adapter writes `Vary`, parse only what it lists: a hint outside
 * that list would change the response without changing the cache key. With
 * `sendAcceptCH: false` the app owns both headers, so everything is parsed.
 *
 * @param {Record<string, any>} headers
 * @param {ReturnType<typeof normalizeUaOptions>} opts
 */
function hintHeaders(headers, opts) {
  if (!opts.clientHints) {
    return undefined;
  }
  if (!opts.sendAcceptCH) {
    return headers;
  }
  return Object.fromEntries(opts.hints.map(name => [name, headers[name]]));
}

/** @type {WeakMap<object, PropertyDescriptorMap>} */
const descriptorCache = new WeakMap();

/**
 * The property descriptors of a (frozen, shared) parse result, made
 * configurable again so each request's copy is an ordinary object.
 *
 * @param {object} parsed
 * @returns {PropertyDescriptorMap}
 */
function descriptorsOf(parsed) {
  let descriptors = descriptorCache.get(parsed);
  if (!descriptors) {
    descriptors = Object.getOwnPropertyDescriptors(parsed);
    for (const descriptor of Object.values(descriptors)) {
      descriptor.configurable = true;
      if ('value' in descriptor) {
        descriptor.writable = true;
      }
    }
    descriptorCache.set(parsed, descriptors);
  }
  return descriptors;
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
    headers: hintHeaders(headers, opts),
    clientHints: opts.clientHints,
  });

  const bot = opts.detectBots ? detectBot(ua) : null;
  // Copy the lazy getters rather than spreading them — a spread reads every
  // getter and runs every parser, though most handlers read one field. The
  // descriptors are built once per cached parse result.
  const result = /** @type {import('../index.js').UAResult & { bot: import('../bots.js').BotInfo | null }} */ (
    Object.defineProperties({}, descriptorsOf(parsed))
  );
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

const CATEGORIES = new Set(Object.values(BOT_CATEGORY));

/**
 * `verify` is checked by the verifier it configures.
 *
 * @param {BotGuardOptions} [options]
 */
function assertBotGuardOptions(options) {
  const path = 'botGuard.options';
  assertOptionalObject(options, path);
  if (!options) {
    return;
  }
  // A string is iterable and would become a set of characters that matches nothing.
  for (const name of /** @type {const} */ (['allow', 'deny'])) {
    const list = /** @type {unknown} */ (options[name]);
    if (list !== undefined && !((isArray(list) || list instanceof Set) && [...list].every(isString))) {
      throw invalidArgument(`${path}.${name} must be an array of category names`);
    }
    // A misspelt or made-up name (`cli`, `library` are bot types, not
    // categories) would match no bot and block nothing.
    const unknown = list === undefined ? undefined : [...list].find(category => !CATEGORIES.has(category));
    if (unknown !== undefined) {
      throw invalidArgument(
        `${path}.${name}: ${JSON.stringify(unknown)} is not a bot category; use one of ${[...CATEGORIES].join(', ')}`,
      );
    }
  }
  assertEach(options, path, ['denyAll'], assertBoolean);
  assertEach(options, path, ['onBlocked', 'onAllowed'], assertFunction);
  const { status } = options;
  if (status !== undefined && !(isInteger(status) && status >= 100 && status <= 599)) {
    throw invalidArgument(`${path}.status must be an HTTP status code`);
  }
}

/**
 * @param {BotGuardOptions} [options]
 */
export function normalizeBotGuardOptions(options) {
  assertBotGuardOptions(options);
  const opts = { ...options, status: options?.status ?? 403 };
  return {
    ...opts,
    allowSet: opts.allow ? new Set(opts.allow) : null,
    denySet: opts.deny ? new Set(opts.deny) : null,
    verifier:
      opts.verify === undefined || /** @type {unknown} */ (opts.verify) === false
        ? null
        : createCrawlerVerifier(opts.verify),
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
 * DNS check for a bot the category rules let through. Never rejects.
 *
 * @param {import('../bots.js').BotInfo} bot
 * @param {unknown} req
 * @param {ReturnType<typeof normalizeBotGuardOptions>} opts
 * @returns {Promise<{ bot: import('../bots.js').BotInfo & { verification?: string }, blocked: boolean }>}
 */
export async function verifyClaim(bot, req, opts) {
  const verifier = /** @type {NonNullable<typeof opts.verifier>} */ (opts.verifier);
  const domains = verifier.domainsFor(bot.name);
  if (!domains) {
    return { bot, blocked: false };
  }
  let ip;
  try {
    ip = verifier.getIp ? verifier.getIp(req) : readRequestIp(req);
  } catch {
    ip = undefined;
  }
  const verification = await verifier.verify(ip, domains);
  const blocked = verification === 'spoofed' || (verification === 'unverified' && verifier.onError === 'block');
  // `detectBot` results are cached and shared: annotate a copy.
  return { bot: { ...bot, verification }, blocked };
}

/**
 * @param {import('../bots.js').BotInfo} bot
 */
export function botDeniedBody(bot) {
  return { error: 'bot_denied', category: bot.category };
}
