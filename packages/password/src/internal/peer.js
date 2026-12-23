import { PasswordError, ErrorCode } from '../errors.js';

/**
 * Loader for an optional peer dependency (`argon2`, `bcryptjs`).
 *
 * The import runs on first use, never at module load, so importing the
 * package works without the peer installed. The outcome is cached: the
 * module on success, and on failure every later call throws
 * `MISSING_PEER_DEP` without another `import()`.
 *
 * `importer` is a function holding a literal `import('<name>')` so that
 * bundlers still see the specifier.
 *
 * @param {() => Promise<any>} importer
 * @param {string} message  The actionable `MISSING_PEER_DEP` message.
 * @returns {() => Promise<any>}
 */
export function loadPeer(importer, message) {
  /** @type {any} */
  let impl = null;
  let probed = false;
  /** @param {unknown} [cause] */
  const missing = cause => new PasswordError(ErrorCode.MISSING_PEER_DEP, message, cause ? { cause } : undefined);

  return async function load() {
    if (probed) {
      if (impl) {
        return impl;
      }
      throw missing();
    }
    try {
      const mod = await importer();
      // CJS packages expose their API on `.default` under ESM interop.
      impl = mod.default ?? mod;
    } catch (cause) {
      probed = true;
      throw missing(cause);
    }
    probed = true;
    return impl;
  };
}

export const loadArgon2 = loadPeer(
  () => import('argon2'),
  "@exortek/password's argon2 backend requires the 'argon2' npm package. Install it as a peer:\n\n  yarn add argon2\n\nOr, if node-gyp is not an option for your deploy target, use the scrypt backend instead:\n\n  import * as scrypt from '@exortek/password/scrypt'\n",
);

export const loadBcrypt = loadPeer(
  () => import('bcryptjs'),
  "@exortek/password's bcrypt backend requires the 'bcryptjs' npm package. Install it as a peer:\n\n  yarn add bcryptjs\n\nbcryptjs is pure JavaScript (no native build) and works on Alpine, serverless, and edge runtimes. If you'd rather not use bcrypt at all, scrypt (Node native) or argon2 (peer) are better choices for new deployments.",
);
