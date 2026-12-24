/**
 * Forward-confirmed reverse DNS for crawlers that claim to be a search
 * engine: the address's PTR name must sit under the vendor's domain, and
 * that name must resolve back to the address.
 */

import { promises as dns } from 'node:dns';
import { BlockList, isIP } from 'node:net';

import { expandIpv6Groups, normalizeIp } from '@exortek/shared/ip';
import { isFunction, isInteger, isObject } from '@exortek/shared/predicates';

import { LRUCache } from './cache.js';
import { invalidArgument } from './guards.js';

// Vendor-published suffixes. A crawler missing here (DuckDuckBot, Baiduspider…)
// is not judged. `googleusercontent.com` is left out on purpose: cloud
// customers' machines resolve under it.
const GOOGLE_SEARCH = ['googlebot.com', 'google.com'];
const BING = ['search.msn.com'];
const CRAWLER_DOMAINS = new Map([
  ['googlebot', GOOGLE_SEARCH],
  ['google-inspectiontool', GOOGLE_SEARCH],
  ['storebot-google', GOOGLE_SEARCH],
  ['adsbot-google', ['google.com']],
  ['adsbot-google-mobile', ['google.com']],
  ['apis-google', ['google.com']],
  ['mediapartners-google', ['google.com']],
  ['bingbot', BING],
  ['adidxbot', BING],
  ['bingpreview', BING],
  ['applebot', ['applebot.apple.com']],
]);
const YANDEX = ['yandex.ru', 'yandex.net', 'yandex.com'];

// An address from these ranges is a proxy or a test client, never a crawler.
const notPublic = new BlockList();
for (const [network, prefix] of /** @type {Array<[string, number]>} */ ([
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
])) {
  notPublic.addSubnet(network, prefix, 'ipv4');
}
notPublic.addAddress('::1', 'ipv6');
notPublic.addSubnet('fc00::', 7, 'ipv6');
notPublic.addSubnet('fe80::', 10, 'ipv6');

// DNS answering "there is no such record" is an answer, not a failure.
const NO_RECORD = new Set(['ENOTFOUND', 'ENODATA']);
const UNVERIFIED_TTL_MS = 30_000;
// A wrong "spoofed" blocks a real crawler, so it is kept for less time than
// a "verified".
const SPOOFED_TTL_MS = 5 * 60_000;
const MAX_PTR_NAMES = 5;

/**
 * @typedef {Object} VerifyOptions
 * @property {'allow' | 'block'} [onError='allow'] - what to do when the lookup fails or times out, or the
 *   address is not public
 * @property {number} [timeout=2000] - milliseconds for the whole check
 * @property {number} [cacheTtl=3600000] - milliseconds a verdict is kept
 * @property {number} [cacheMax=1000] - most addresses cached
 * @property {number} [maxLookups=50] - most lookups in flight; a request past it is `'unverified'` without a lookup
 * @property {(req: any) => string | undefined} [getIp] - client address; default `req.ip`, then the socket peer
 * @property {{ resolvePtr?: Function, reverse?: Function, resolve4: Function, resolve6: Function, cancel?: Function }} [resolver]
 *   — default: a `node:dns` resolver. The PTR lookup uses `resolvePtr` on the
 *   `in-addr.arpa` / `ip6.arpa` name, which keeps "no such record" apart
 *   from a resolver failure. A resolver with only `reverse` is accepted, but
 *   `reverse` reports a failing resolver as "not found", so with it any PTR
 *   error counts as `'unverified'`, never as `'spoofed'`.
 */

/** @typedef {'verified' | 'spoofed' | 'unverified'} Verification */

/**
 * @param {string} botName
 * @returns {string[] | undefined}
 */
function domainsFor(botName) {
  const name = botName.toLowerCase();
  return name.startsWith('yandex') ? YANDEX : CRAWLER_DOMAINS.get(name);
}

/**
 * The reverse-lookup name of an address: `4.3.2.1.in-addr.arpa`, or the
 * nibbles of an IPv6 address in reverse under `ip6.arpa`.
 *
 * @param {string} ip
 * @param {'ipv4' | 'ipv6'} family
 * @returns {string}
 */
function arpaName(ip, family) {
  if (family === 'ipv4') {
    return `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  }
  return `${expandIpv6Groups(ip).join('').toLowerCase().split('').reverse().join('.')}.ip6.arpa`;
}

/**
 * @param {true | VerifyOptions} options
 */
export function createCrawlerVerifier(options) {
  if (options !== true && !isObject(options)) {
    throw invalidArgument('botGuard.options.verify must be true or an options object');
  }
  const {
    onError = 'allow',
    timeout = 2000,
    cacheTtl = 3_600_000,
    cacheMax = 1000,
    maxLookups = 50,
    getIp,
    resolver,
  } = options === true ? {} : options;

  if (onError !== 'allow' && onError !== 'block') {
    throw invalidArgument("botGuard.options.verify.onError must be 'allow' or 'block'");
  }
  for (const [name, value] of Object.entries({ timeout, cacheTtl, cacheMax, maxLookups })) {
    if (!isInteger(value) || value < 1) {
      throw invalidArgument(`botGuard.options.verify.${name} must be a positive integer`);
    }
  }
  if (getIp !== undefined && !isFunction(getIp)) {
    throw invalidArgument('botGuard.options.verify.getIp must be a function');
  }
  if (
    resolver !== undefined &&
    !(
      isObject(resolver) &&
      [resolver.resolve4, resolver.resolve6].every(isFunction) &&
      (isFunction(resolver.resolvePtr) || isFunction(resolver.reverse))
    )
  ) {
    throw invalidArgument(
      'botGuard.options.verify.resolver must have resolve4, resolve6 and resolvePtr (or reverse) methods',
    );
  }

  const cache = new LRUCache(cacheMax);
  /** @type {NonNullable<VerifyOptions['resolver']> | undefined} */
  let defaultResolver;
  let inFlight = 0;

  /**
   * @param {NonNullable<VerifyOptions['resolver']>} dnsResolver
   * @param {string} ip
   * @param {string[]} domains
   * @returns {Promise<Verification>}
   */
  async function resolve(dnsResolver, ip, domains) {
    const family = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
    let names;
    if (isFunction(dnsResolver.resolvePtr)) {
      try {
        names = await dnsResolver.resolvePtr(arpaName(ip, family));
      } catch (err) {
        return NO_RECORD.has(/** @type {NodeJS.ErrnoException} */ (err)?.code ?? '') ? 'spoofed' : 'unverified';
      }
    } else {
      try {
        names = await /** @type {Function} */ (dnsResolver.reverse)(ip);
      } catch {
        // `reverse` falls back to the hosts file when DNS fails and then
        // reports the miss as ENOTFOUND: no error from it proves anything.
        return 'unverified';
      }
    }
    const hosts = /** @type {string[]} */ (names)
      .map(host => host.toLowerCase().replace(/\.$/, ''))
      .filter(host => domains.some(domain => host.endsWith(`.${domain}`)))
      .slice(0, MAX_PTR_NAMES);

    let failed = false;
    for (const host of hosts) {
      try {
        const addresses = await (family === 'ipv6' ? dnsResolver.resolve6(host) : dnsResolver.resolve4(host));
        // BlockList compares addresses, not their spelling.
        const forward = new BlockList();
        for (const address of addresses) {
          forward.addAddress(address, family);
        }
        if (forward.check(ip, family)) {
          return 'verified';
        }
      } catch (err) {
        failed ||= !NO_RECORD.has(/** @type {NodeJS.ErrnoException} */ (err)?.code ?? '');
      }
    }
    return failed ? 'unverified' : 'spoofed';
  }

  // Never rejects: a DNS problem must not fail the request.
  /**
   * @param {string} ip
   * @param {string[]} domains
   * @returns {Promise<Verification>}
   */
  async function lookup(ip, domains) {
    let timer;
    try {
      // One resolver (one c-ares channel) for every lookup of this verifier.
      // A time-out only ends the wait: cancelling would abort the other
      // requests' lookups on the same channel, and c-ares gives up on its own.
      const dnsResolver = resolver ?? (defaultResolver ??= new dns.Resolver({ timeout, tries: 1 }));
      const expired = new Promise(done => {
        timer = setTimeout(() => done('unverified'), timeout);
        timer.unref?.();
      });
      return await Promise.race([resolve(dnsResolver, ip, domains), expired]);
    } catch {
      return 'unverified';
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * @param {string | undefined} address
   * @param {string[]} domains
   * @returns {Promise<Verification>}
   */
  function cached(address, domains) {
    const ip = address ? normalizeIp(address) : '';
    const version = isIP(ip);
    if (version === 0 || notPublic.check(ip, version === 6 ? 'ipv6' : 'ipv4')) {
      return Promise.resolve('unverified');
    }
    const key = `${domains[0]} ${ip}`;
    const hit = cache.get(key);
    if (hit && hit.expires > Date.now()) {
      return hit.verdict;
    }
    // A negative verdict covers the address's whole IPv6 /64: one client
    // holds 2^64 addresses there and could otherwise skip the cache at will.
    const subnetKey =
      version === 6 ? `${domains[0]} ${expandIpv6Groups(ip).slice(0, 4).join(':').toLowerCase()}/64` : null;
    const subnetHit = subnetKey === null ? undefined : cache.get(subnetKey);
    if (subnetHit && subnetHit.expires > Date.now()) {
      return subnetHit.verdict;
    }
    if (inFlight >= maxLookups) {
      return Promise.resolve('unverified');
    }
    inFlight++;
    const entry = { expires: Infinity, verdict: lookup(ip, domains) };
    cache.set(key, entry);
    entry.verdict.then(verdict => {
      inFlight--;
      const ttl =
        verdict === 'verified'
          ? cacheTtl
          : Math.min(cacheTtl, verdict === 'spoofed' ? SPOOFED_TTL_MS : UNVERIFIED_TTL_MS);
      entry.expires = Date.now() + ttl;
      if (subnetKey !== null && verdict !== 'verified') {
        cache.set(subnetKey, { expires: entry.expires, verdict: entry.verdict });
      }
    });
    return entry.verdict;
  }

  return {
    onError,
    getIp,
    verify: cached,
    domainsFor,
  };
}
