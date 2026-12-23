/**
 * `@exortek/oauth2` — OAuth 2.1 for Node.js.
 *
 * The root entry exposes the central `createOAuth` hub and the
 * `defineProvider` factory (for custom / self-hosted providers), plus
 * the security primitives every flow is built on: PKCE (RFC 7636),
 * `state` / `nonce` CSRF nonces (RFC 6749 §10.12, RFC 9700), and the
 * error surface. Provider presets are imported from `./providers/*`, the
 * authorization server from `./server`.
 */
export { createOAuth } from './oauth.js';
/** @typedef {import('./internal/discovery.js').DiscoveryDocument} DiscoveryDocument */
export { discover } from './internal/discovery.js';
export { sealFlowSession, openFlowSession } from './middleware/core.js';
export { defineProvider, mapStandardClaims, WarningCode } from './providers/_base.js';
/**
 * @typedef {import('./providers/_base.js').ProviderAppOptions} ProviderAppOptions
 * @typedef {import('./providers/_base.js').ProviderDefinition} ProviderDefinition
 * @typedef {import('./providers/_base.js').ResolvedProvider} ResolvedProvider
 * @typedef {import('./providers/_base.js').NormalizedUser} NormalizedUser
 * @typedef {import('./providers/_base.js').NormalizedUserFields} NormalizedUserFields
 * @typedef {import('./providers/_base.js').Warning} Warning
 * @typedef {import('./flow/callback.js').CallbackResult} CallbackResult
 */
/**
 * @template {ProviderAppOptions} [O=ProviderAppOptions]
 * @typedef {import('./providers/_base.js').ProviderFactory<O>} ProviderFactory
 */
export { ErrorCode, OAuth2Error } from './internal/errors.js';
export { CODE_CHALLENGE_METHOD, createPkcePair, challengeFromVerifier, verifyChallenge } from './internal/pkce.js';
export { randomState, randomNonce } from './internal/state.js';
