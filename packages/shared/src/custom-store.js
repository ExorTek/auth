/**
 * Family factory for the `customStore(impl)` wrapper every store-shipping
 * package exposes.
 *
 * Each package used to hand-roll the same three steps: assert `impl` is an
 * object, assert its required methods are functions, then async-wrap
 * every call so a sync implementation is transparently promoted to the
 * async store interface. Only the method-name arrays and the typed error
 * differ. This collapses all of that into one binding per package.
 *
 * Consumers: `apikey`, `challenge`, `magic-link`, `opaque`, `session`.
 */

import { isObject, isFunction } from './predicates.js';

/**
 * Assert `impl` is an object exposing every method in `required` as a function.
 * Throws the caller's typed error (via `wrap`) on the first failure. Used on
 * its own by stores that keep a caller's implementation verbatim (jwt / paseto
 * token registries), and internally by {@link createCustomStoreValidator}.
 *
 * @param {unknown} impl
 * @param {readonly string[]} required
 * @param {(message: string) => Error} wrap
 *   The package's error factory; its returned error is thrown. A `wrap` that
 *   throws directly also works (the outer `throw` is then unreachable).
 * @returns {void}
 */
export function assertStoreShape(impl, required, wrap) {
  if (!isObject(impl)) {
    throw wrap(`customStore(impl) requires an object with { ${required.join(', ')} } methods`);
  }
  for (const name of required) {
    if (!isFunction(/** @type {any} */ (impl)[name])) {
      throw wrap(`customStore: impl.${name} is required and must be a function`);
    }
  }
}

/**
 * @param {object} spec
 * @param {readonly string[]} spec.required
 *   Methods that must exist on `impl`; missing ones fail at construction time.
 * @param {readonly string[]} [spec.optional]
 *   Methods wrapped through only when present (feature-gated store extras).
 * @param {(message: string) => Error} spec.wrap
 *   The package's error factory (its `invalidArgument`) — called with a
 *   diagnostic message; its returned typed error is thrown so
 *   `err instanceof <Pkg>Error` holds. A `wrap` that throws directly also
 *   works (the outer `throw` is then unreachable).
 * @param {Record<string, (result: any) => any>} [spec.coerce]
 *   Optional per-method post-processor applied to the resolved result — e.g.
 *   opaque coerces `set` to `undefined` so a native `Map.set` return value
 *   can't leak out as `Promise<Map>`.
 * @returns {(impl: Record<string, any>) => Record<string, (...args: any[]) => Promise<any>>}
 */
export function createCustomStoreValidator({ required, optional = [], wrap, coerce = {} }) {
  return function customStore(impl) {
    assertStoreShape(impl, required, wrap);

    /** @type {Record<string, (...args: any[]) => Promise<any>>} */
    const store = {};
    // Async wrappers: a method that throws synchronously rejects like the
    // promise-returning interface promises, instead of throwing at the call.
    const bind = (/** @type {string} */ name) => {
      const post = coerce[name];
      store[name] = post ? async (...args) => post(await impl[name](...args)) : async (...args) => impl[name](...args);
    };

    for (const name of required) {
      bind(name);
    }
    for (const name of optional) {
      if (isFunction(impl[name])) {
        bind(name);
      }
    }
    return store;
  };
}
