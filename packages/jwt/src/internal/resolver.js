/**
 * Verify-side key resolver — adapter over the shared implementation,
 * with `KeyInput` widened to also accept the jwt-specific PEM string
 * and X.509 certificate shapes (see `keys.js`). `normalizeKey` throws
 * typed `JwtError`s that propagate untouched; missing-key failures
 * raised by the shared resolver are wrapped into
 * {@link ErrorCode.KEY_NOT_FOUND}.
 */

import { makeResolveKey } from '@exortek/shared/jose-sig';

import { JwtError, ErrorCode } from './errors.js';
import { normalizeKey } from './keys.js';

/**
 * @typedef {import('node:crypto').KeyObject} KeyObj
 * @typedef {import('./keys.js').KeyInput} KeyInput
 * @typedef {(header: Record<string, unknown>) => KeyInput | Promise<KeyInput>} KeyResolverFn
 */

/** @type {(keyish: KeyInput | KeyInput[] | KeyResolverFn, header: Record<string, unknown>, alg: string) => Promise<KeyObj>} */
export const resolveKey = makeResolveKey(JwtError, ErrorCode, normalizeKey);
