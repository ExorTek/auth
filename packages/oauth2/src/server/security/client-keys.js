/**
 * Resolve a client's public verification keys for the signature-based
 * flows (`private_key_jwt` client auth, JAR request objects). A client
 * registers either a `jwksUri` (fetched + cached via `@exortek/jwks`) or
 * an inline `jwks` JWK Set. Both resolve to something `@exortek/jwt`'s
 * `verify` accepts as `keyish`: the remote set is already a resolver; the
 * inline set becomes a `kid`-aware resolver so a signed token's `kid`
 * selects the right key (importing to bare KeyObjects would drop the
 * `kid` and break selection).
 *
 * Resolvers are cached per server: a remote set by its `jwks_uri` (so the
 * JWKS response cache actually survives between requests instead of every
 * token request and every `/authorize?request=` triggering a fetch) and an
 * inline set by client id and a digest of the set, so a database-backed
 * registry that returns a fresh descriptor per lookup still imports once.
 */
import { createHash } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { Readable } from 'node:stream';

import { createRemoteJWKS, JwksError } from '@exortek/jwks';
import { importJWK } from '@exortek/jwk';
import { isArray, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';

const MAX_REMOTE_RESOLVERS = 1000;
const MAX_INLINE_RESOLVERS = 1000;

/**
 * @typedef {(hostname: string, options: { all: true, verbatim: true }) => Promise<Array<{ address: string, family?: number }>>} JwksDnsLookup
 */

/** @type {JwksDnsLookup} */
let activeDnsLookup = dnsLookup;
/** @type {typeof httpsRequest} */
let activeHttpsRequest = httpsRequest;

/**
 * Test seam: override the DNS lookup used by `resolveJwksHost` (pass `undefined`
 * to restore `dns.promises.lookup`). Not part of the public API.
 *
 * @internal
 * @param {JwksDnsLookup | undefined} fn
 */
export function _setJwksLookupForTests(fn) {
  activeDnsLookup = fn ?? dnsLookup;
}

/**
 * Test seam: override `https.request` used by pinned `jwks_uri` fetches (pass
 * `undefined` to restore `https.request`). Not part of the public API.
 *
 * @internal
 * @param {typeof httpsRequest | undefined} fn
 */
export function _setJwksRequestForTests(fn) {
  activeHttpsRequest = fn ?? httpsRequest;
}

/**
 * @typedef {(client: import('../clients.js').Client) => Promise<Function>} ClientKeyResolver
 */

/**
 * @param {{ allowJwksHost?: (hostname: string, url: URL) => boolean, registrationEnabled?: boolean, resolveJwksHost?: boolean }} [options]
 *   `allowJwksHost` gates the destination of a `jwksUri` fetch. A client's
 *   `jwks_uri` is client-supplied — under dynamic registration it is chosen
 *   by whoever registered — so when registration is enabled and no gate is
 *   configured, loopback, private and link-local hosts are refused by
 *   default (an SSRF lever into the server's own network). When
 *   `resolveJwksHost` is `true`, each fetch also resolves the hostname via
 *   DNS, refuses if any returned address is non-public, and pins the HTTPS
 *   connection to a checked address.
 * @returns {ClientKeyResolver}
 */
export function createClientKeyResolver(options = {}) {
  const allowHost = jwksHostGate(options);
  const resolveHost = options.resolveJwksHost === true;

  /** @type {Map<string, Function>} jwks_uri → remote resolver (insertion-ordered LRU) */
  const remote = new Map();
  /** @type {Map<string, Promise<Function>>} client id + key-set digest → inline resolver (insertion-ordered LRU) */
  const inline = new Map();

  return async function resolveClientKeys(client) {
    if (isNonEmptyString(client.jwksUri)) {
      const cached = remote.get(client.jwksUri);
      if (cached) {
        remote.delete(client.jwksUri);
        remote.set(client.jwksUri, cached);
        return cached;
      }
      let resolver;
      try {
        const remoteResolver = createRemoteJWKS(
          client.jwksUri,
          resolveHost ? { allowHost, fetch: pinnedFetch } : allowHost ? { allowHost } : {},
        );
        resolver = resolveHost ? unwrapServerError(remoteResolver) : remoteResolver;
      } catch (err) {
        if (err instanceof ServerError) {
          throw err;
        }
        throw new ServerError(
          ProtocolError.INVALID_CLIENT,
          `client jwks_uri was refused: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      if (remote.size >= MAX_REMOTE_RESOLVERS) {
        remote.delete(/** @type {string} */ (remote.keys().next().value));
      }
      remote.set(client.jwksUri, resolver);
      return resolver;
    }
    if (isObject(client.jwks) && isArray(client.jwks.keys) && client.jwks.keys.length > 0) {
      const cacheKey = `${client.clientId}\n${createHash('sha256').update(JSON.stringify(client.jwks.keys)).digest('base64url')}`;
      let pending = inline.get(cacheKey);
      if (pending) {
        inline.delete(cacheKey);
      } else {
        pending = inlineResolver(client.jwks.keys);
        if (inline.size >= MAX_INLINE_RESOLVERS) {
          inline.delete(/** @type {string} */ (inline.keys().next().value));
        }
        // A key that fails to import must not poison the cache.
        pending.catch(() => inline.delete(cacheKey));
      }
      inline.set(cacheKey, pending);
      return pending;
    }
    throw new ServerError(ProtocolError.INVALID_CLIENT, `client ${JSON.stringify(client.clientId)} has no JWKS`);
  };
}

/**
 * @param {Array<Record<string, unknown>>} keys
 * @returns {Promise<Function>}
 */
async function inlineResolver(keys) {
  const entries = await Promise.all(
    keys.map(
      async jwk =>
        /** @type {[string | undefined, import('node:crypto').KeyObject]} */ ([
          isNonEmptyString(jwk.kid) ? jwk.kid : undefined,
          await importJWK(jwk),
        ]),
    ),
  );
  const byKid = new Map(entries.filter(([kid]) => kid !== undefined));
  const all = entries.map(([, key]) => key);
  return (/** @type {{ kid?: unknown } | undefined} */ header) => {
    const kid = header?.kid;
    if (isNonEmptyString(kid)) {
      const match = byKid.get(kid);
      if (match) {
        return match;
      }
      // A named kid that isn't in the set is a hard miss.
      throw new ServerError(ProtocolError.INVALID_CLIENT, `no client key matches kid ${JSON.stringify(kid)}`);
    }
    if (all.length === 1) {
      return all[0];
    }
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'the signed token has no kid but the client has multiple keys');
  };
}

/**
 * The `jwks_uri` host gate in force: the deployment's `allowJwksHost`, else
 * {@link isPublicHost} while dynamic registration is enabled, else none.
 * Registration applies the same gate, so a refused host is refused when the
 * client registers, not at its first assertion.
 *
 * @param {{ allowJwksHost?: (hostname: string, url: URL) => boolean, registrationEnabled?: boolean }} options
 * @returns {((hostname: string, url: URL) => boolean) | undefined}
 */
export function jwksHostGate(options) {
  if (isFunction(options.allowJwksHost)) {
    return options.allowJwksHost;
  }
  return options.registrationEnabled === true ? isPublicHost : undefined;
}

/**
 * Default `jwks_uri` host gate under dynamic registration: refuse names and
 * IP literals that point back into the server's own or private networks,
 * and single-label names (`intranet`, `redis`), which only a local resolver
 * can answer. This is a literal check — a public name that resolves to a
 * private address is only stopped by a deployment-supplied `allowJwksHost`
 * (or an egress proxy).
 *
 * @param {string} hostname
 * @returns {boolean}
 */
export function isPublicHost(hostname) {
  // One trailing dot names the same host (`localhost.`); a zone id
  // (`fe80::1%eth0`) never changes which network it is.
  const trimmed = hostname
    .replace(/^\[|\]$/g, '')
    .toLowerCase()
    .replace(/\.$/, '');
  const zoneIdx = trimmed.indexOf('%');
  const host = zoneIdx === -1 ? trimmed : trimmed.slice(0, zoneIdx);
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return false;
  }
  const family = isIP(host);
  if (family === 4) {
    return isPublicIPv4(host.split('.').map(Number));
  }
  if (family === 6) {
    return isPublicIPv6(ipv6Bytes(host));
  }
  // A name without a dot is resolved through the local search domains.
  return host.includes('.') && !host.endsWith('.svc') && !host.includes('.svc.');
}

/** @param {number[]} o four octets @returns {boolean} */
function isPublicIPv4([a, b, c]) {
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

/**
 * Judge an IPv6 address from its 16 bytes, so every spelling of the same
 * address (dotted or hex mapped form, expanded zeros) gets the same answer.
 * Transition formats that embed an IPv4 address (mapped, compatible, NAT64,
 * 6to4) are judged by the embedded address.
 *
 * @param {number[]} b
 * @returns {boolean}
 */
function isPublicIPv6(b) {
  const zeros = (/** @type {number} */ n) => b.slice(0, n).every(x => x === 0);
  if (zeros(15) && (b[15] === 0 || b[15] === 1)) {
    return false; // :: and ::1
  }
  if (zeros(10) && b[10] === 0xff && b[11] === 0xff) {
    return isPublicIPv4(b.slice(12)); // ::ffff:0:0/96 mapped
  }
  if (zeros(12)) {
    return isPublicIPv4(b.slice(12)); // ::/96 compatible
  }
  if (zeros(8) && b[8] === 0xff && b[9] === 0xff && b[10] === 0 && b[11] === 0) {
    return isPublicIPv4(b.slice(12)); // ::ffff:0:0:0/96 translated (RFC 2765)
  }
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && b[4] === 0x00 && b[5] === 0x01) {
    return false; // 64:ff9b:1::/48 local-use NAT64 (RFC 8215)
  }
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && b.slice(4, 12).every(x => x === 0)) {
    return isPublicIPv4(b.slice(12)); // 64:ff9b::/96 NAT64
  }
  if (b[0] === 0x20 && b[1] === 0x02) {
    return isPublicIPv4(b.slice(2, 6)); // 2002::/16 6to4
  }
  if (b[0] === 0x20 && b[1] === 0x01 && ((b[2] === 0x00 && b[3] === 0x00) || (b[2] === 0x0d && b[3] === 0xb8))) {
    return false; // Teredo and documentation
  }
  return !((b[0] & 0xfe) === 0xfc || (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) || b[0] === 0xff);
}

/**
 * Expand a valid IPv6 literal (compressed, with an optional dotted-quad
 * tail) to 16 bytes.
 *
 * @param {string} host
 * @returns {number[]}
 */
function ipv6Bytes(host) {
  let text = host;
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (tail) {
    const hex = (/** @type {string} */ n) => Number(n).toString(16).padStart(2, '0');
    text = `${text.slice(0, lastColon + 1)}${hex(tail[1])}${hex(tail[2])}:${hex(tail[3])}${hex(tail[4])}`;
  }
  const [head, rest] = text.split('::');
  const left = head === '' ? [] : head.split(':');
  const right = rest === undefined || rest === '' ? [] : rest.split(':');
  const missing = 8 - left.length - right.length;
  const groups = rest === undefined ? left : [...left, ...Array(missing).fill('0'), ...right];
  return groups.flatMap(g => {
    const n = parseInt(g, 16);
    return [n >> 8, n & 0xff];
  });
}

// RESOLVE-AND-PIN REMOTE JWKS

/**
 * @param {string} hostname
 * @returns {ServerError}
 */
function jwksHostRefused(hostname) {
  return new ServerError(
    ProtocolError.INVALID_CLIENT,
    `client jwks_uri was refused: host ${JSON.stringify(hostname)} is not allowed`,
  );
}

/**
 * Validate a single DNS-returned IP address by reusing {@link isPublicHost},
 * returning its IP family (`4` or `6`) when public or `0` when refused.
 *
 * @param {unknown} address
 * @returns {0 | 4 | 6}
 */
function checkedPublicAddressFamily(address) {
  if (!isNonEmptyString(address)) {
    return 0;
  }
  const bare = address.replace(/^\[|\]$/g, '');
  const zoneIdx = bare.indexOf('%');
  const ip = zoneIdx === -1 ? bare : bare.slice(0, zoneIdx);
  const family = isIP(ip);
  if ((family !== 4 && family !== 6) || !isPublicHost(address)) {
    return 0;
  }
  return family;
}

/**
 * Resolve every address for `hostname`, refuse if any address is non-public,
 * and return the first checked address to pin the TCP/TLS connection to.
 *
 * @param {string} hostname
 * @returns {Promise<{ address: string, family: 4 | 6 }>}
 */
async function resolveAndPinHost(hostname) {
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  const records = await activeDnsLookup(bareHost, { all: true, verbatim: true });
  if (!isArray(records) || records.length === 0) {
    throw jwksHostRefused(hostname);
  }
  /** @type {{ address: string, family: 4 | 6 } | undefined} */
  let pinned;
  for (const record of records) {
    const address = isObject(record) ? record.address : undefined;
    const family = checkedPublicAddressFamily(address);
    if (family === 0) {
      throw jwksHostRefused(hostname);
    }
    if (pinned === undefined) {
      pinned = { address: /** @type {string} */ (address), family };
    }
  }
  return /** @type {{ address: string, family: 4 | 6 }} */ (pinned);
}

/**
 * @param {RequestInit['headers']} input
 * @returns {Record<string, string>}
 */
function toNodeHeaders(input) {
  /** @type {Record<string, string>} */
  const out = {};
  if (input === undefined) {
    return out;
  }
  new Headers(input).forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

/**
 * Fetch implementation backed by `node:https` with a custom `lookup` pinned
 * to the checked address, keeping SNI and TLS certificate verification on
 * the original hostname and disabling socket pooling so a pooled connection
 * cannot bypass the pin.
 *
 * @param {{ address: string, family: 4 | 6 }} pinned
 * @returns {typeof fetch}
 */
function createPinnedFetch(pinned) {
  return function doPinnedFetch(input, init = {}) {
    const parsed = input instanceof URL ? input : new URL(String(input));
    const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
    /** @type {import('node:net').LookupFunction} */
    const lookup = (_host, opts, cb) => {
      if (isFunction(opts)) {
        /** @type {Function} */ (opts)(null, pinned.address, pinned.family);
        return;
      }
      if (opts?.all) {
        cb(null, [{ address: pinned.address, family: pinned.family }]);
      } else {
        cb(null, pinned.address, pinned.family);
      }
    };

    return new Promise((resolve, reject) => {
      const req = activeHttpsRequest(
        parsed,
        {
          method: init.method ?? 'GET',
          headers: toNodeHeaders(init.headers),
          lookup,
          // RFC 6066 §3 forbids IP literals in SNI; hostnames keep original SNI + cert check.
          servername: isIP(bareHost) === 0 ? bareHost : undefined,
          agent: false,
          signal: init.signal ?? undefined,
        },
        res => {
          try {
            const status = res.statusCode ?? 0;
            if (status < 200 || status > 599) {
              res.destroy();
              reject(new Error(`unexpected HTTP status ${status}`));
              return;
            }
            const headers = new Headers();
            for (const [key, value] of Object.entries(res.headers)) {
              if (isArray(value)) {
                for (const item of value) {
                  headers.append(key, item);
                }
              } else if (value !== undefined) {
                headers.set(key, value);
              }
            }
            const nullBody = status === 204 || status === 205 || status === 304;
            const body = nullBody ? null : /** @type {ReadableStream} */ (Readable.toWeb(res));
            if (nullBody) {
              res.resume();
            }
            resolve(new Response(body, { status, headers }));
          } catch (err) {
            res.destroy();
            reject(err);
          }
        },
      );
      req.on('error', reject);
      req.end();
    });
  };
}

/**
 * Custom `fetch` passed to `createRemoteJWKS` when `resolveJwksHost` is
 * enabled: resolves and validates every DNS address on every call before
 * opening an HTTPS connection pinned to a checked address.
 *
 * @type {typeof fetch}
 */
async function pinnedFetch(input, init = {}) {
  const parsed = input instanceof URL ? input : new URL(typeof input === 'string' ? input : input.url);
  const pinned = await resolveAndPinHost(parsed.hostname);
  return createPinnedFetch(pinned)(parsed, init);
}

/**
 * `createRemoteJWKS` wraps any error thrown by a custom `fetch` in a
 * `JwksError(FETCH_FAILED)` carrying the original error as `cause`. Unwrap a
 * `ServerError` from `resolveAndPinHost` so a refused host surfaces as the
 * same `ServerError(INVALID_CLIENT)` as a synchronous host-gate refusal.
 *
 * @param {(header: { kid?: string, alg?: string }) => Promise<import('node:crypto').KeyObject>} fn
 * @returns {(header: { kid?: string, alg?: string }) => Promise<import('node:crypto').KeyObject>}
 */
function unwrapServerError(fn) {
  return async header => {
    try {
      return await fn(header);
    } catch (err) {
      if (err instanceof JwksError && err.cause instanceof ServerError) {
        throw err.cause;
      }
      throw err;
    }
  };
}
