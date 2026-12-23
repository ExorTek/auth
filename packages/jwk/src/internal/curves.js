/**
 * Curve tables for JWK. The data lives in `@exortek/shared/curves` (inlined
 * at build); this module keeps the local import path stable.
 */
export {
  EC_CURVES,
  EC_CURVES_INVERSE,
  OKP_CURVES,
  OKP_CURVES_INVERSE,
  EC_COORD_BYTES,
  OKP_KEY_BYTES,
  isSmallOrderEd25519,
} from '@exortek/shared/curves';
