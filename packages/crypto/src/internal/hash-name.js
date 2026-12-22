import { invalidArgument } from './guards.js';

/**
 * Every digest selector in this package is `options.hash`. The older spellings
 * (`algo`, `digest`, `kdf`) still work as deprecated aliases. Two different
 * values are refused: picking one silently would hash with a digest the caller
 * did not ask for.
 *
 * @param {Record<string, any> | undefined} options
 * @param {'algo' | 'digest' | 'kdf'} alias
 * @returns {any}  The chosen digest name, or `undefined` for the default.
 */
export function hashName(options, alias) {
  const current = options?.hash;
  const old = options?.[alias];
  if (current !== undefined && old !== undefined && current !== old) {
    throw invalidArgument(
      `options.hash and options.${alias} name different digests; pass only options.hash (${alias} is deprecated)`,
    );
  }
  return current ?? old;
}
