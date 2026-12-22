import { makeSplitCompact } from '@exortek/shared/jose-sig';
import { JwtError, ErrorCode } from './errors.js';

/**
 * Split a compact JWT into its three base64url segments. Shared by
 * `decode`, `verify` and `peek`.
 */
export const splitCompact = makeSplitCompact(JwtError, ErrorCode, 'JWT');
