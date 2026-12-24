/**
 * Remote JWKS — fetch, cache, and resolve keys from a remote
 * `/.well-known/jwks.json` endpoint with automatic kid-miss refetch.
 *
 * Returns a resolver function for `jwt.verify(token, resolver, { alg: [...] })`.
 */

import { importJWK } from '@exortek/jwk/import';
import { validate } from '@exortek/jwk/validate';
import { fetchJsonCapped, redactUrl } from '@exortek/shared/fetch-capped';
import { isString, isFunction, isObject } from '@exortek/shared/predicates';
import { JwksError, ErrorCode } from './errors.js';
import { isVerificationKey } from './internal/key-use.js';
import {
  assertFunction,
  assertNonEmptyString,
  assertNonNegativeInt,
  assertPositiveInt,
  invalidArgument,
  parseNonNegativeDuration,
} from './internal/guards.js';

/** The longest delay `setTimeout` honours (2^31 - 1 ms). */
const MAX_TIMER_MS = 2_147_483_647;

/**
 * @typedef {object} RemoteJWKSOptions
 * @property {boolean}        [cache=true]           enable response caching
 * @property {string|number}  [cacheTtl='10m']       cache lifetime (ms or duration string)
 * @property {number}         [maxCacheKeys=100]     max cached KeyObjects kept in memory (LRU eviction)
 * @property {number}         [cooldownMs=10000]     min ms between refetches on kid-miss
 * @property {number}         [timeout=5000]         fetch timeout in ms
 * @property {boolean}        [allowInsecure=false]   allow http:// URIs (default https only)
 * @property {boolean}        [staleWhileError=false] serve stale cached keys when a refetch fails
 * @property {string|number}  [maxStale=Infinity]    with staleWhileError, how long past cacheTtl stale keys may still be served (ms or duration string)
 * @property {AbortSignal}    [signal]               caller-provided AbortSignal forwarded to fetch
 * @property {Record<string, string>} [headers]      extra headers sent on the fetch request
 * @property {(header: { kid?: string, alg?: string }, error: Error) => void} [onInvalidKey] called when a key cannot be resolved (kid not found, alg mismatch, or a key that cannot be imported); an error it throws is ignored
 * @property {number}         [maxResponseSize=1048576] max bytes accepted from the JWKS endpoint (default 1 MB)
 * @property {(hostname: string, url: URL) => boolean | Promise<boolean>} [allowHost] gate on the destination host, awaited before every fetch; only `true` lets the request through. A host name check cannot see what the name resolves to at connect time: put an address check in a custom agent or egress proxy
 * @property {typeof fetch}   [fetch]                custom fetch implementation (defaults to global `fetch`)
 */

/**
 * The resolver `createRemoteJWKS` returns: pass it as the key of
 * `jwt.verify` / `jws.verify`. A header without `kid` selects by `alg`.
 *
 * @typedef {((header: { kid?: string, alg?: string }) => Promise<import('node:crypto').KeyObject>) & { reload: () => Promise<void>, cachedKids: () => string[] }} RemoteResolver
 */

/**
 * Create a remote JWKS resolver that fetches and caches keys from `uri`.
 *
 * The returned function has the `async (header) => KeyObject` signature
 * expected by `@exortek/jws` and `@exortek/jwt` verify surfaces.
 *
 * @param {string} uri  The JWKS endpoint URL.
 * @param {RemoteJWKSOptions} [options]
 * @returns {RemoteResolver}
 */
export function createRemoteJWKS(uri, options = {}) {
  assertNonEmptyString(uri, 'createRemoteJWKS.uri');

  /** @type {URL} */
  let parsed;
  try {
    parsed = new URL(uri);
  } catch (cause) {
    throw invalidArgument('createRemoteJWKS.uri is not a valid URL', { cause });
  }
  // fetch() refuses a URL with credentials and would put the whole URL,
  // secret included, into its error on every resolve: refuse it up front.
  if (parsed.username !== '' || parsed.password !== '') {
    throw invalidArgument('createRemoteJWKS.uri must not carry credentials; send them with options.headers');
  }
  // the query string must not reach error messages or logs
  const safeUri = redactUrl(uri);
  const {
    cache: cacheEnabled = true,
    cacheTtl: cacheTtlInput = '10m',
    maxCacheKeys = 100,
    cooldownMs = 10_000,
    timeout = 5_000,
    allowInsecure = false,
    staleWhileError = false,
    maxStale: maxStaleInput = Infinity,
    signal: externalSignal,
    headers: extraHeaders,
    onInvalidKey,
    maxResponseSize = 1_048_576,
    allowHost,
    fetch: customFetch,
  } = options;

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw invalidArgument('createRemoteJWKS.uri must use http or https');
  }
  if (parsed.protocol === 'http:' && !allowInsecure) {
    throw invalidArgument('createRemoteJWKS.uri must use https (pass allowInsecure: true to allow http)');
  }

  if (onInvalidKey !== undefined && !isFunction(onInvalidKey)) {
    throw invalidArgument('createRemoteJWKS.options.onInvalidKey must be a function');
  }
  if (customFetch !== undefined) {
    assertFunction(customFetch, 'createRemoteJWKS.options.fetch');
  }

  // Where the URI is chosen by someone other than the operator — a client
  // registering its own `jwks_uri`, for instance — the destination is worth
  // constraining. The gate is awaited before every fetch (a DNS-based check
  // is naturally async, and its answer can change); a synchronous answer is
  // also checked here so a refused URI fails at creation. Only `true` passes.
  const hostRefused = () =>
    invalidArgument(`createRemoteJWKS.uri host ${JSON.stringify(parsed.hostname)} is not allowed`);
  if (allowHost !== undefined) {
    if (!isFunction(allowHost)) {
      throw invalidArgument('createRemoteJWKS.options.allowHost must be a function');
    }
    const early = allowHost(parsed.hostname, parsed);
    if (isObject(early) && isFunction(/** @type {any} */ (early).then)) {
      // Decided before the first fetch; never an unhandled rejection here.
      /** @type {Promise<unknown>} */ (early).then(undefined, () => {});
    } else if (early !== true) {
      throw hostRefused();
    }
  }

  /**
   * Await the host gate, refusing anything but `true`.
   *
   * @returns {Promise<void>}
   */
  async function assertHostAllowed() {
    if (allowHost === undefined) {
      return;
    }
    let allowed;
    try {
      allowed = await allowHost(parsed.hostname, parsed);
    } catch (cause) {
      throw invalidArgument(`createRemoteJWKS.uri host ${JSON.stringify(parsed.hostname)} check failed`, { cause });
    }
    if (allowed !== true) {
      throw hostRefused();
    }
  }

  // A string or NaN here would compare as NaN and switch the bound off.
  // 0 never worked: a 0 ms timer aborts at once and a 0-byte cap refuses
  // every body. setTimeout cannot wait longer than 2^31 - 1 ms.
  assertPositiveInt(maxResponseSize, 'createRemoteJWKS.options.maxResponseSize');
  assertPositiveInt(timeout, 'createRemoteJWKS.options.timeout');
  if (timeout > MAX_TIMER_MS) {
    throw invalidArgument(`createRemoteJWKS.options.timeout must be at most ${MAX_TIMER_MS} ms`);
  }
  for (const [name, value] of /** @type {const} */ ([
    ['cooldownMs', cooldownMs],
    ['maxCacheKeys', maxCacheKeys],
  ])) {
    assertNonNegativeInt(value, `createRemoteJWKS.options.${name}`);
  }
  const cacheTtl = parseNonNegativeDuration(cacheTtlInput, 'createRemoteJWKS.options.cacheTtl');
  const maxStale =
    maxStaleInput === Infinity
      ? Infinity
      : parseNonNegativeDuration(maxStaleInput, 'createRemoteJWKS.options.maxStale');

  /** @type {Record<string, unknown>[] | null} */
  let jwksCache = null;
  /** @type {Map<string, Record<string, unknown>[]>} the cached keys by kid, rebuilt with the set */
  let keysByKid = new Map();

  /**
   * Replace the cached key set and its kid index together.
   *
   * @param {Record<string, unknown>[]} list
   */
  function setKeys(list) {
    /** @type {Map<string, Record<string, unknown>[]>} */
    const index = new Map();
    for (const jwk of list) {
      if (isString(jwk.kid)) {
        const bucket = index.get(jwk.kid);
        if (bucket) {
          bucket.push(jwk);
        } else {
          index.set(jwk.kid, [jwk]);
        }
      }
    }
    jwksCache = list;
    keysByKid = index;
  }
  /** @type {number} */
  let cachedAt = 0;
  /** @type {number} */
  let lastFetchAt = 0;
  /** @type {Promise<void> | null} */
  let inflightFetch = null;
  /** @type {Error | null} outcome of the most recent fetch; null after a success */
  let lastFetchError = null;
  /** a reload() failed: the cached set counts as stale until a fetch succeeds */
  let reloadFailed = false;

  /**
   * Fetch the remote JWKS document. Concurrent callers coalesce onto a
   * single in-flight request. On success the `jwksCache` and
   * `keyObjectCache` are replaced; on failure the old cache survives
   * but `lastFetchAt` is still updated so cooldown applies.
   *
   * @returns {Promise<void>}
   */
  async function fetchJWKS() {
    if (inflightFetch) {
      await inflightFetch;
      return;
    }

    async function doFetch() {
      await assertHostAllowed();
      const {
        response: res,
        body,
        invalidJson,
      } = await fetchJsonCapped(
        uri,
        { headers: { accept: 'application/json', ...extraHeaders } },
        {
          timeoutMs: timeout,
          maxBytes: maxResponseSize,
          signal: externalSignal,
          fetchImpl: customFetch,
          fail: fetchFailure,
        },
      );

      if (!res.ok) {
        throw new JwksError(ErrorCode.FETCH_FAILED, `JWKS fetch failed: ${safeUri} responded with ${res.status}`);
      }

      if (invalidJson || body === undefined) {
        throw new JwksError(ErrorCode.FETCH_FAILED, `JWKS response from ${safeUri} is not valid JSON`);
      }
      if (!isObject(body) || !Array.isArray(body.keys)) {
        throw new JwksError(
          ErrorCode.FETCH_FAILED,
          `JWKS response from ${safeUri} is not a valid JWK Set (missing "keys" array)`,
        );
      }

      // Keys without a kid and duplicate kids are both kept: selection by
      // kid / alg happens at resolve time (RFC 7517 allows both)
      /** @type {Record<string, unknown>[]} */
      const keyList = [];
      for (const jwk of body.keys) {
        if (!isObject(jwk)) {
          continue;
        }
        try {
          validate(/** @type {Record<string, unknown>} */ (jwk), { requirePublic: true });
          keyList.push(/** @type {Record<string, unknown>} */ (jwk));
        } catch {
          // skip keys we cannot validate — providers may include
          // algorithms or key types we do not support
        }
      }

      setKeys(keyList);
      keyObjectCache.clear();
      cachedAt = Date.now();
      lastFetchError = null;
      reloadFailed = false;
    }

    inflightFetch = doFetch()
      .catch(err => {
        lastFetchError = err;
        throw err;
      })
      .finally(() => {
        lastFetchAt = Date.now();
        inflightFetch = null;
      });

    await inflightFetch;
  }

  /** @returns {boolean} */
  function isCacheStale() {
    return !jwksCache || !cacheEnabled || reloadFailed || Date.now() - cachedAt > cacheTtl;
  }

  /** @returns {boolean} */
  function canRefetch() {
    return Date.now() - lastFetchAt >= cooldownMs;
  }

  /**
   * Whether the cached set may still be served after a failed refetch:
   * only with `staleWhileError`, and never past `cacheTtl + maxStale`.
   *
   * @returns {boolean}
   */
  function mayServeStale() {
    return staleWhileError && jwksCache !== null && Date.now() - cachedAt <= cacheTtl + maxStale;
  }

  /**
   * Refetch; a failure is swallowed only when stale keys may be served.
   *
   * @returns {Promise<void>}
   */
  async function refetch() {
    try {
      await fetchJWKS();
    } catch (err) {
      if (!mayServeStale()) {
        throw err;
      }
    }
  }

  /** @type {Map<Record<string, unknown>, import('node:crypto').KeyObject>} */
  const keyObjectCache = new Map();

  /**
   * Resolve a cached `KeyObject` for a JWK, importing it on first access
   * (LRU eviction when `maxCacheKeys` is reached).
   *
   * A key that passes `validate` but cannot be imported (a point off its
   * curve, say) is dropped from the set and reported as `KEY_NOT_FOUND`.
   *
   * @param {Record<string, unknown>} jwk
   * @param {{ kid?: string, alg?: string }} header
   * @returns {Promise<import('node:crypto').KeyObject>}
   */
  async function getKeyObject(jwk, header) {
    const cached = keyObjectCache.get(jwk);
    if (cached) {
      keyObjectCache.delete(jwk);
      keyObjectCache.set(jwk, cached);
      return cached;
    }

    let keyObject;
    try {
      keyObject = await importJWK(jwk);
    } catch (cause) {
      if (jwksCache) {
        setKeys(jwksCache.filter(k => k !== jwk));
      }
      throw selectionError(
        header,
        `key kid=${JSON.stringify(jwk.kid)} in the JWKS at ${safeUri} cannot be imported`,
        ErrorCode.KEY_NOT_FOUND,
        cause,
      );
    }

    if (keyObjectCache.size >= maxCacheKeys) {
      const first = keyObjectCache.keys().next().value;
      keyObjectCache.delete(/** @type {Record<string, unknown>} */ (first));
    }
    keyObjectCache.set(jwk, keyObject);

    return keyObject;
  }

  /**
   * @param {{ kid?: string, alg?: string }} header
   * @param {string} message
   * @param {string} [code]
   * @param {unknown} [cause]
   * @returns {JwksError}
   */
  function selectionError(header, message, code = ErrorCode.KEY_NOT_FOUND, cause = undefined) {
    const err = new JwksError(code, message, { cause });
    if (onInvalidKey) {
      try {
        onInvalidKey(/** @type {any} */ (header), err);
      } catch {
        // a failing notification hook must not replace the typed error
      }
    }
    return err;
  }

  /**
   * Pick the one key a token header selects. A key published with an `alg`
   * never verifies a token declaring a different one. A token without
   * `kid` selects by `alg` and is accepted only when exactly one key is
   * compatible; it is never tried against every key.
   *
   * @param {{ kid?: string, alg?: string }} header
   * @returns {Record<string, unknown> | null} `null` when no key carries the kid
   */
  function selectJwk(header) {
    const kid = isString(header?.kid) && header.kid !== '' ? header.kid : undefined;
    const alg = isString(header?.alg) ? header.alg : undefined;
    if (kid === undefined && alg === undefined) {
      throw selectionError(header, 'token has no "kid" or "alg" header — cannot resolve key from remote JWKS');
    }

    const pool = kid === undefined ? (jwksCache ?? []) : (keysByKid.get(kid) ?? []);
    if (pool.length === 0) {
      return null;
    }

    // an encryption-only key must never verify a signature
    const usable = pool.filter(isVerificationKey);
    if (usable.length === 0) {
      throw selectionError(
        header,
        `key for kid=${JSON.stringify(kid)} is not a signature verification key ("use" / "key_ops")`,
      );
    }

    const compatible = alg === undefined ? usable : usable.filter(k => (isString(k.alg) ? k.alg === alg : true));
    if (compatible.length === 0) {
      throw selectionError(
        header,
        `kid=${JSON.stringify(kid)} found but alg mismatch: key has ${usable.map(k => k.alg).join('/')}, token has ${alg}`,
        ErrorCode.ALG_MISMATCH,
      );
    }
    if (compatible.length > 1) {
      throw selectionError(
        header,
        `${compatible.length} keys in the JWKS at ${safeUri} match this token (kid=${JSON.stringify(kid)}, alg=${alg}) — refusing to guess`,
      );
    }
    return compatible[0];
  }

  /**
   * Resolve a key by JWT/JWS header. Compatible with
   * `jwt.verify(token, resolver, options)` and `jws.verify(token, resolver, options)`.
   *
   * On a cache miss the endpoint is re-fetched once (rate-limited by
   * `cooldownMs`) so provider-side key rotations are picked up without
   * waiting for the full `cacheTtl` to expire.
   *
   * @param {{ kid?: string, alg?: string }} header
   * @returns {Promise<import('node:crypto').KeyObject>}
   */
  async function resolver(header) {
    if (isCacheStale()) {
      if (canRefetch()) {
        await refetch();
      } else if (!jwksCache) {
        throw new JwksError(
          ErrorCode.FETCH_FAILED,
          `JWKS at ${safeUri} has not been fetched yet and cooldown is active`,
        );
      } else if (lastFetchError && !mayServeStale()) {
        // The last refetch failed and stale keys are not allowed (or have
        // aged out): the cooldown must not turn that into a stale answer.
        throw lastFetchError;
      }
    }

    let jwk = selectJwk(header);
    if (jwk) {
      return getKeyObject(jwk, header);
    }

    // miss refetch — provider may have rotated keys
    if (canRefetch()) {
      await refetch();
      jwk = selectJwk(header);
      if (jwk) {
        return getKeyObject(jwk, header);
      }
    }

    const kid = header?.kid;
    throw selectionError(
      header,
      isString(kid) && kid !== ''
        ? `no key with kid=${JSON.stringify(kid)} in the JWKS at ${safeUri}`
        : `no key matching alg=${JSON.stringify(header?.alg)} in the JWKS at ${safeUri}`,
    );
  }

  /**
   * Re-fetch the remote JWKS endpoint now, ignoring `cacheTtl` and the
   * cooldown. The working key set is replaced only when the fetch succeeds.
   * When it fails the set counts as stale: it is served only under
   * `staleWhileError` (within `maxStale`). A fetch already in flight is
   * awaited first, then a new one starts.
   *
   * @returns {Promise<void>}
   */
  resolver.reload = async function reload() {
    while (inflightFetch) {
      await inflightFetch.catch(() => {});
    }
    try {
      await fetchJWKS();
    } catch (err) {
      reloadFailed = true;
      throw err;
    }
  };

  /** @returns {string[]} The `kid` values currently held in cache. */
  resolver.cachedKids = function cachedKids() {
    return jwksCache ? jwksCache.map(k => k.kid).filter(isString) : [];
  };

  return resolver;
}

/**
 * Map a transport failure from `fetchCapped` to the package error, keeping
 * the underlying error (connection refused, certificate) as `cause`.
 *
 * @param {import('@exortek/shared/fetch-capped').FetchFailure} reason
 * @param {string} message
 * @param {unknown} [cause]
 * @returns {JwksError}
 */
function fetchFailure(reason, message, cause) {
  const hint = reason === 'too_large' ? ' (maxResponseSize)' : '';
  return new JwksError(ErrorCode.FETCH_FAILED, `JWKS ${message}${hint}`, { cause });
}
