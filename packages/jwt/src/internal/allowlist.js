import { makeRequireAllowlist, makeAssertHeaderShape, makeAssertAlgAllowed } from '@exortek/shared/jose-sig';
import { JwtError, ErrorCode } from './errors.js';

export const requireAllowlist = makeRequireAllowlist(JwtError, ErrorCode);

export const assertHeaderShape = makeAssertHeaderShape(JwtError, ErrorCode);

export const assertAlgAllowed = makeAssertAlgAllowed(JwtError, ErrorCode);
