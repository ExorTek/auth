/**
 * The PASETO version/purpose registry. A token's leading `vN.purpose.`
 * bytes bind the exact primitive set — this is what makes PASETO immune
 * to the algorithm-confusion attacks that plague JWT: there is no
 * negotiable `alg` header, the version dictates the primitive.
 *
 * The registry holds v4 only; v3, v2 and v1 are not implemented (see the
 * README "Why not" list).
 *
 *   v4.local    XChaCha20 + keyed BLAKE2b (enc-then-MAC)  — internal tokens
 *   v4.public   Ed25519                                   — external tokens
 */

export const V4_LOCAL = 'v4.local';
export const V4_PUBLIC = 'v4.public';

/** Curated, modern default. `verify`/`decrypt` accept these unless overridden. */
export const SUPPORTED = Object.freeze([V4_LOCAL, V4_PUBLIC]);
