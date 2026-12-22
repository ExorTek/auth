/**
 * Offline AAGUID → authenticator-name lookup.
 *
 * Public API for the `@exortek/passkey/aaguid` subpath. Ships a
 * hand-curated baseline.
 *
 * Usage:
 *   import { lookup } from '@exortek/passkey/aaguid';
 *   lookup('ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4');
 *   // → { name: 'Google Password Manager' }
 *   lookup('unknown-uuid');
 *   // → null
 */

export { AAGUID_TABLE as table, lookup } from './aaguid-table.js';
