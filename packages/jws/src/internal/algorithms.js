/**
 * `@exortek/shared/jose-sig` algorithm table bound to `JwsError`. `lookup('none')`
 * throws {@link ErrorCode.UNSUPPORTED_ALGORITHM}; the sign / verify surfaces
 * have a dedicated {@link ErrorCode.ALGORITHM_NONE_FORBIDDEN} fast-path so
 * the user's diagnostic is actionable.
 */

import { makeLookupAlg, registry } from '@exortek/shared/jose-sig';
import { JwsError, ErrorCode } from './errors.js';

/** @typedef {import('@exortek/shared/algorithms').AlgDescriptor} AlgDescriptor */

/** Every JOSE algorithm identifier this package supports. */
export const SUPPORTED = registry.SUPPORTED;

export const lookup = makeLookupAlg(JwsError, ErrorCode);
