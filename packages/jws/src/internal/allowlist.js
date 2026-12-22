import { makeRequireAllowlist, makeAssertHeaderShape, makeAssertAlgAllowed } from '@exortek/shared/jose-sig';
import { JwsError, ErrorCode } from './errors.js';

export const requireAllowlist = makeRequireAllowlist(JwsError, ErrorCode);

export const assertHeaderShape = makeAssertHeaderShape(JwsError, ErrorCode);

export const assertAlgAllowed = makeAssertAlgAllowed(JwsError, ErrorCode);
