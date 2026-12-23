/**
 * Access + refresh token pair with reuse detection, shared by `@exortek/jwt`
 * and `@exortek/paseto`. Refresh rotation follows RFC 6749 §10.4: a refresh
 * token submitted twice outside the network-race grace window revokes the
 * whole family and raises `REFRESH_REUSED`.
 *
 * The rotation state machine lives here once. Each package binds the parts
 * that depend on the token format: how the access token is minted, how a
 * signed refresh token is minted, and how its own option shape is validated.
 */

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

import { createKeyMutex } from './mutex.js';
import { revocationBlocks } from './registry-store.js';
import { isFiniteNumber, isFunction, isInteger, isNumber, isString, isNullish } from './predicates.js';
import { parseDurationSeconds } from './duration.js';
import { resolveHashFn, resolveEncoding, randomBuffer } from './polymorphic.js';

// The grace window re-accepts a spent refresh token, so it stays a network-race
// allowance, not a replay window.
const MAX_REUSE_WINDOW_SEC = 60;

// 128 bits: below this an opaque refresh token is guessable.
const MIN_REFRESH_TOKEN_BYTES = 16;

// A revoked family leaves a tombstone (no familyId metadata, so deleteAll
// for the family never removes it) until the longest-lived refresh expires.
// It records when the family was revoked: it blocks every lineage of the
// family started before that moment, not a later login that reuses a
// caller-supplied family id. A record without a lineage start time (written
// by an earlier version) is always blocked.
const tombstoneKey = (/** @type {string} */ familyId) => `fam-revoked:${familyId}`;

// revoke / revokeAll do not know the refresh lifetime: without
// `options.expiresIn` the tombstone covers refresh tokens up to 30 days old.
const DEFAULT_REVOKE_TOMBSTONE_SEC = 30 * 24 * 60 * 60;

/**
 * @typedef {Object} TokenPairBinding
 * @property {new (code: string, message: string, extra?: any) => Error} ErrorClass
 * @property {{ REVOKED: string, REFRESH_REUSED: string, STORE_ERROR: string }} codes
 * @property {{
 *   invalidArgument: (message: string, extra?: any) => Error,
 *   assertObject: (value: unknown, name: string) => void,
 *   assertNonEmptyString: (value: unknown, name: string) => void,
 * }} guards      the package's own bound argument guards
 * @property {string} graceLabel    HKDF info that seals the grace-window successor
 * @property {(options: any) => void | Promise<void>} assertFormatOptions
 *   validates the option shape for the token format; throws the package error
 * @property {(payload: Record<string, unknown>, secret: any, access: any) => { token: string, expiresAt: Date } | Promise<{ token: string, expiresAt: Date }>} mintAccess
 * @property {(payload: Record<string, unknown>, secret: any, refresh: any, expiresInSec: number) => string | Promise<string>} mintSignedRefresh
 */

/**
 * Build `create`, `rotate`, `revoke` and `revokeAll` for one token format.
 *
 * @param {TokenPairBinding} binding
 */
export function createTokenPair(binding) {
  const { ErrorClass, codes, guards, graceLabel, assertFormatOptions, mintAccess, mintSignedRefresh } = binding;
  const { invalidArgument, assertObject, assertNonEmptyString } = guards;

  // Fallback for stores without atomic markUsed — serialises the get→check→add
  // sequence in-process so two concurrent rotate calls for the same key don't
  // both observe usedAt:null.
  const rotateLock = createKeyMutex();

  const reused = () =>
    new ErrorClass(codes.REFRESH_REUSED, 'rotate: refresh token family was revoked (reuse detected, RFC 6749 §10.4)');

  /**
   * Run one store call. A custom store may throw anything; hand the caller
   * the package's own STORE_ERROR with the original as `cause`.
   *
   * @template T
   * @param {string} what
   * @param {() => Promise<T> | T} call
   * @returns {Promise<T>}
   */
  async function storeOp(what, call) {
    try {
      return await call();
    } catch (err) {
      if (err instanceof ErrorClass) {
        throw err;
      }
      throw new ErrorClass(
        codes.STORE_ERROR,
        `${what}: store failed — ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  const tombstoneExpiry = (/** @type {any} */ refresh) =>
    Math.floor(Date.now() / 1000) + Math.floor(parseDurationSeconds(refresh.expiresIn));

  // The successor is sealed under a key derived from the spent refresh token, so
  // only its holder can read it and a store leak reveals no live token.
  const successorKey = (/** @type {string} */ oldToken) =>
    Buffer.from(hkdfSync('sha256', oldToken, '', graceLabel, 32));

  /**
   * @param {string} oldToken
   * @param {string} token
   * @param {Date} expiresAt
   */
  function sealSuccessor(oldToken, token, expiresAt) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', successorKey(oldToken), iv);
    const body = JSON.stringify({ t: token, e: Math.floor(expiresAt.getTime() / 1000) });
    const ct = Buffer.concat([cipher.update(body, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64url');
  }

  /**
   * @param {string} oldToken
   * @param {string} sealed
   */
  function unsealSuccessor(oldToken, sealed) {
    try {
      const raw = Buffer.from(sealed, 'base64url');
      const decipher = createDecipheriv('aes-256-gcm', successorKey(oldToken), raw.subarray(0, 12));
      decipher.setAuthTag(raw.subarray(12, 28));
      const body = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8'));
      return isString(body.t) && isNumber(body.e) ? { token: body.t, expiresAtSec: body.e } : null;
    } catch {
      return null;
    }
  }

  /**
   * Produce `{ plaintext, storeKey }` for a refresh token. Custom
   * `refresh.generate` wins; otherwise mint random bytes (opaque default)
   * or a signed refresh token (`opaque: false`), then hash for storage.
   */
  /**
   * @param {any} refresh
   * @param {Record<string, unknown>} payload
   * @param {any} secret
   * @param {number} expiresAtSec
   */
  async function generateRefresh(refresh, payload, secret, expiresAtSec) {
    if (isFunction(refresh.generate)) {
      const result = await refresh.generate();
      if (isNullish(result) || !isString(result.plaintext) || !isString(result.storeKey)) {
        throw invalidArgument('refresh.generate: must return { plaintext, storeKey } strings');
      }
      return result;
    }

    let plaintext;
    if (refresh.opaque === false) {
      plaintext = await mintSignedRefresh(payload, secret, refresh, expiresAtSec - Math.floor(Date.now() / 1000));
    } else {
      const size = refresh.tokenSize ?? 32;
      if (!isInteger(size) || size < MIN_REFRESH_TOKEN_BYTES) {
        throw invalidArgument(`refresh.tokenSize must be an integer of at least ${MIN_REFRESH_TOKEN_BYTES} bytes`);
      }
      const encoder = resolveEncoding(refresh.encoding, invalidArgument);
      plaintext = encoder(randomBuffer(size));
    }

    const hashFn = resolveHashFn(refresh, invalidArgument);
    const storeKey = await hashFn(plaintext);
    return { plaintext, storeKey };
  }

  /**
   * Mint an access token and a refresh token, and describe the refresh
   * record to store. Nothing is written.
   *
   * @param {Record<string, unknown>} payload
   * @param {any} options
   * @param {string | undefined} familyId
   * @param {number} startedAt  ms epoch the lineage started (the login, not this rotation)
   */
  async function mintPair(payload, options, familyId, startedAt) {
    const { secret, access, refresh } = options;
    const family = familyId || randomBytes(8).toString('hex');

    const now = Math.floor(Date.now() / 1000);
    const refreshExpiresAtSec = now + Math.floor(parseDurationSeconds(refresh.expiresIn));

    const minted = await mintAccess(payload, secret.access, access);
    const { plaintext: refreshPlaintext, storeKey: refreshStoreKey } = await generateRefresh(
      refresh,
      payload,
      secret.refresh,
      refreshExpiresAtSec,
    );

    return {
      pair: {
        accessToken: minted.token,
        refreshToken: refreshPlaintext,
        accessExpiresAt: minted.expiresAt,
        refreshExpiresAt: new Date(refreshExpiresAtSec * 1000),
        familyId: family,
      },
      child: {
        key: refreshStoreKey,
        expiresAt: refreshExpiresAtSec,
        metadata: { familyId: family, startedAt, payload, usedAt: null },
      },
    };
  }

  /**
   * @param {Record<string, unknown>} payload
   * @param {any} options
   */
  async function create(payload, options) {
    await assertFormatOptions(options);
    return storePair(payload, options, options.familyId, Date.now());
  }

  /**
   * @param {Record<string, unknown>} payload
   * @param {any} options
   * @param {string | undefined} familyId
   * @param {number} startedAt
   */
  async function storePair(payload, options, familyId, startedAt) {
    const { pair, child } = await mintPair(payload, options, familyId, startedAt);
    await storeOp('create', () => options.refresh.store.add(child.key, child.expiresAt, child.metadata));
    return pair;
  }

  /**
   * Revoke a family: write its tombstone, then delete its records. The
   * tombstone comes first so a rotation that is still in flight cannot store
   * its successor after the delete. A store with no room for the tombstone
   * must not keep the family alive: delete first, which frees room, then
   * write it again.
   *
   * @param {any} store
   * @param {string} familyId
   * @param {number} tombstoneExpiresAtSec
   * @param {string} what
   * @returns {Promise<number>} records deleted
   */
  async function revokeFamily(store, familyId, tombstoneExpiresAtSec, what) {
    const addTombstone = async () =>
      store.add(tombstoneKey(familyId), tombstoneExpiresAtSec, { revokedAt: Date.now() });
    const marked = await addTombstone().then(
      () => true,
      () => false,
    );
    const deleted = await storeOp(what, () => store.deleteAll({ familyId }));
    if (!marked) {
      await storeOp(what, addTombstone);
    }
    return Number(deleted) || 0;
  }

  /**
   * Tombstone expiry for revoke / revokeAll.
   *
   * @param {any} options
   * @param {string} name
   */
  function revokeTombstoneExpiry(options, name) {
    let seconds = DEFAULT_REVOKE_TOMBSTONE_SEC;
    if (options.expiresIn !== undefined) {
      try {
        seconds = Math.floor(parseDurationSeconds(options.expiresIn));
      } catch (err) {
        throw invalidArgument(`${name}.options.expiresIn must be a duration`, { cause: err });
      }
      if (!(seconds > 0)) {
        throw invalidArgument(`${name}.options.expiresIn must be a positive duration`);
      }
    }
    return Math.floor(Date.now() / 1000) + seconds;
  }

  /**
   * When the lineage of a record started. A record written by an earlier
   * version has no start time; its successor starts a lineage now.
   *
   * @param {Record<string, any>} meta
   */
  const lineageStart = meta => (isFiniteNumber(meta.startedAt) ? meta.startedAt : Date.now());

  /**
   * Whether the family of a record is revoked for the record's lineage.
   *
   * @param {any} store
   * @param {Record<string, any>} meta
   */
  async function familyRevoked(store, meta) {
    if (!isString(meta.familyId)) {
      return false;
    }
    const revocation = await storeOp('rotate', () => store.get(tombstoneKey(meta.familyId)));
    return revocationBlocks(revocation, meta.startedAt);
  }

  /**
   * Answer a replay inside the grace window: the recorded successor refresh
   * token plus a fresh access token. No new refresh record is minted.
   *
   * @param {string} oldRefreshToken
   * @param {Record<string, any>} meta
   * @param {any} options
   */
  async function graceReplay(oldRefreshToken, meta, options) {
    const successor = isString(meta.successor) ? unsealSuccessor(oldRefreshToken, meta.successor) : null;
    if (successor === null) {
      // The first rotation has not finished recording its successor yet (or the
      // record predates this field): no second lineage may be minted for it.
      throw new ErrorClass(codes.REVOKED, 'rotate: refresh token was just rotated; retry with the new token');
    }
    if (await familyRevoked(options.refresh.store, meta)) {
      throw reused();
    }
    const payload = options.payload || meta.payload || {};
    const minted = await mintAccess(payload, options.secret.access, options.access);
    return {
      accessToken: minted.token,
      refreshToken: successor.token,
      accessExpiresAt: minted.expiresAt,
      refreshExpiresAt: new Date(successor.expiresAtSec * 1000),
      familyId: meta.familyId,
    };
  }

  /**
   * Rotate a refresh token — issue a fresh pair and consume the old
   * refresh. A second use of the same refresh (outside the grace window)
   * revokes the whole family and raises `REFRESH_REUSED` (RFC 6749 §10.4).
   * Concurrent rotations of the same token are serialised — via the store's
   * atomic `markUsed` (CAS / Lua) when available, else an in-process mutex.
   *
   * @param {string} oldRefreshToken
   * @param {any} options
   */
  async function rotate(oldRefreshToken, options) {
    await assertFormatOptions(options);
    assertNonEmptyString(oldRefreshToken, 'rotate.refreshToken');
    const { refresh } = options;
    const detectReuse = options.detectReuse !== false;
    const graceSec = options.reuseWindow !== undefined ? parseDurationSeconds(options.reuseWindow) : 0;
    if (graceSec > MAX_REUSE_WINDOW_SEC) {
      throw invalidArgument(
        `rotate.options.reuseWindow must be at most ${MAX_REUSE_WINDOW_SEC} seconds; got ${graceSec}`,
      );
    }

    const hashFn = resolveHashFn(refresh, invalidArgument);
    const storeKey = await hashFn(oldRefreshToken);
    const { store } = refresh;
    const hasAtomicRotate = isFunction(store.rotate);
    const hasAtomicMarkUsed = isFunction(store.markUsed);

    const unknownToken = () =>
      new ErrorClass(
        codes.REVOKED,
        'rotate: refresh token is unknown or already revoked (family may have been invalidated)',
      );

    /**
     * A token that was already used: reuse detection, or the grace-window
     * answer. Returns `null` when reuse detection is off, so the caller mints
     * a fresh pair for the spent token.
     *
     * @param {Record<string, any>} meta
     * @param {number} nowSec
     */
    const onReplay = async (meta, nowSec) => {
      const ageSec = nowSec - meta.usedAt;
      const outsideGrace = graceSec === 0 ? true : ageSec > graceSec;
      if (detectReuse && outsideGrace) {
        if (isString(meta.familyId)) {
          await revokeFamily(store, meta.familyId, tombstoneExpiry(refresh), 'rotate');
        } else {
          await storeOp('rotate', () => store.delete(storeKey));
        }
        throw new ErrorClass(
          codes.REFRESH_REUSED,
          `rotate: refresh token reuse detected (used ${ageSec}s ago, outside ${graceSec}s grace) — family revoked (RFC 6749 §10.4)`,
        );
      }
      if (detectReuse) {
        return graceReplay(oldRefreshToken, meta, options);
      }
      return null;
    };

    // The store stamps the parent and stores its successor in one step, after
    // the successor is minted: a failure anywhere leaves the parent unused,
    // so the client's retry is not mistaken for reuse.
    const atomicRotate = async () => {
      const nowSec = Math.floor(Date.now() / 1000);
      const record = await storeOp('rotate', () => store.get(storeKey));
      if (!record) {
        throw unknownToken();
      }
      const meta = record.metadata || {};
      if (isNumber(meta.usedAt)) {
        const answer = await onReplay(meta, nowSec);
        if (answer !== null) {
          return answer;
        }
        return mintAndStore(meta, nowSec);
      }

      const familyId = isString(meta.familyId) ? meta.familyId : undefined;
      const { pair, child } = await mintPair(
        options.payload || meta.payload || {},
        options,
        familyId,
        lineageStart(meta),
      );
      const result = await storeOp('rotate', () =>
        store.rotate(storeKey, nowSec, child, {
          ...(familyId ? { revokedKey: tombstoneKey(familyId), startedAt: meta.startedAt } : {}),
          // Kept on the parent so a replay inside the grace window gets this
          // same pair back, not a second lineage.
          ...(graceSec > 0
            ? { successor: sealSuccessor(oldRefreshToken, pair.refreshToken, pair.refreshExpiresAt) }
            : {}),
        }),
      );
      if (!result) {
        throw unknownToken();
      }
      if (result.outcome === 'revoked') {
        throw reused();
      }
      if (result.outcome === 'used') {
        const answer = await onReplay(result.record.metadata || {}, nowSec);
        return answer ?? mintAndStore(result.record.metadata || {}, nowSec);
      }
      return pair;
    };

    /**
     * Mint and store a successor outside the atomic step: stores without
     * `rotate`, and spent tokens when reuse detection is off.
     *
     * @param {Record<string, any>} meta        the parent's metadata
     * @param {number} nowSec
     * @param {number | null} [parentExpiresAt]  set to keep the grace successor on the parent
     * @param {(() => Promise<unknown>) | null} [undoStamp]  puts the parent back to unused
     */
    const mintAndStore = async (meta, nowSec, parentExpiresAt = null, undoStamp = null) => {
      const payload = options.payload || meta.payload || {};
      const familyId = isString(meta.familyId) ? meta.familyId : undefined;

      let pair;
      try {
        if (await familyRevoked(store, meta)) {
          throw reused();
        }
        pair = await storePair(payload, options, familyId, lineageStart(meta));
      } catch (err) {
        // No successor was issued: put the parent back so the client's retry
        // is not mistaken for reuse. A revoked family stays revoked.
        if (undoStamp && !(err instanceof ErrorClass && /** @type {any} */ (err).code === codes.REFRESH_REUSED)) {
          await Promise.resolve()
            .then(undoStamp)
            .catch(() => {});
        }
        throw err;
      }
      if (await familyRevoked(store, meta)) {
        await storeOp('rotate', () => store.deleteAll({ familyId }));
        throw reused();
      }
      if (graceSec > 0 && detectReuse && parentExpiresAt !== null) {
        // Keep the successor (sealed to the parent token) so a replay inside the
        // grace window gets this same pair back, not a second lineage.
        await storeOp('rotate', () =>
          store.add(storeKey, parentExpiresAt, {
            ...meta,
            usedAt: isNumber(meta.usedAt) ? meta.usedAt : nowSec,
            successor: sealSuccessor(oldRefreshToken, pair.refreshToken, pair.refreshExpiresAt),
          }),
        );
      }
      return pair;
    };

    const legacyRotate = async () => {
      const nowSec = Math.floor(Date.now() / 1000);
      /** @type {{ expiresAt: number, metadata?: Record<string, any> }} */
      let record;
      let isReplay;

      if (hasAtomicMarkUsed) {
        const cas = await storeOp('rotate', () => store.markUsed(storeKey, nowSec));
        if (!cas) {
          throw unknownToken();
        }
        record = cas.record;
        isReplay = !cas.swapped;
      } else {
        record = await storeOp('rotate', () => store.get(storeKey));
        if (!record) {
          throw unknownToken();
        }
        const meta = record.metadata || {};
        isReplay = isNumber(meta.usedAt);
        if (!isReplay) {
          await storeOp('rotate', () => store.add(storeKey, record.expiresAt, { ...meta, usedAt: nowSec }));
        }
      }

      const meta = record.metadata || {};
      if (isReplay) {
        const answer = await onReplay(meta, nowSec);
        if (answer !== null) {
          return answer;
        }
      }
      const undoStamp = isReplay
        ? null
        : () => {
            const { successor: _successor, ...unused } = meta;
            return store.add(storeKey, record.expiresAt, { ...unused, usedAt: null });
          };
      return mintAndStore(meta, nowSec, record.expiresAt, undoStamp);
    };

    if (hasAtomicRotate) {
      return atomicRotate();
    }
    // Stores with atomic markUsed don't need the in-process mutex — the CAS
    // itself serialises. Legacy/custom stores still rely on it.
    if (hasAtomicMarkUsed) {
      return legacyRotate();
    }
    return rotateLock.withLock(storeKey, legacyRotate);
  }

  /**
   * Revoke one refresh token. A token that was already rotated has a live
   * successor: revoking it ends that lineage, so the whole family is revoked.
   *
   * @param {string} refreshToken
   * @param {any} options
   */
  async function revoke(refreshToken, options) {
    assertObject(options, 'revoke.options');
    if (options.store == null) {
      throw invalidArgument('revoke.options.store is required');
    }
    assertNonEmptyString(refreshToken, 'revoke.refreshToken');
    const expiresAtSec = revokeTombstoneExpiry(options, 'revoke');
    const hashFn = resolveHashFn(options, invalidArgument);
    const storeKey = await hashFn(refreshToken);
    const { store } = options;
    const record = await storeOp('revoke', () => store.get(storeKey));
    const meta = record?.metadata;
    if (meta && isString(meta.familyId) && !isNullish(meta.usedAt)) {
      await revokeFamily(store, meta.familyId, expiresAtSec, 'revoke');
      return;
    }
    await storeOp('revoke', () => store.delete(storeKey));
  }

  /**
   * Revoke every refresh token of a family ("log out everywhere"). The
   * tombstone also stops a rotation of the family that is in flight.
   *
   * @param {string} familyId
   * @param {any} options
   */
  async function revokeAll(familyId, options) {
    assertObject(options, 'revokeAll.options');
    if (options.store == null) {
      throw invalidArgument('revokeAll.options.store is required');
    }
    assertNonEmptyString(familyId, 'revokeAll.familyId');
    return revokeFamily(options.store, familyId, revokeTombstoneExpiry(options, 'revokeAll'), 'revokeAll');
  }

  return { create, rotate, revoke, revokeAll };
}
