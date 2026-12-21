/**
 * Own-property table lookup.
 *
 * Option tables (`{ 'aes-256-gcm': {...} }`) are plain objects, so a bare
 * `TABLE[userInput]` also finds inherited keys like `constructor`,
 * `toString` or `__proto__` and hands back a function or the prototype
 * as if it were a registry entry. Every lookup keyed by caller-supplied
 * text goes through here instead.
 */

/**
 * @template T
 * @param {Readonly<Record<string, T>>} table
 * @param {unknown} key
 * @returns {T | undefined} The entry, or `undefined` when `key` is not an own key of `table`.
 */
export function lookupOwn(table, key) {
  return typeof key === 'string' && Object.hasOwn(table, key) ? table[key] : undefined;
}

/**
 * @param {object} table
 * @param {unknown} key
 * @returns {boolean}
 */
export function hasOwnKey(table, key) {
  return typeof key === 'string' && Object.hasOwn(table, key);
}
