import { isFunction, isObject, isString } from './predicates.js';

let counter = 0;

/**
 * Mark a function as a Fastify plugin with encapsulation bypass.
 *
 * Drop-in replacement for the `fastify-plugin` npm package — covers
 * the same symbols and option handling without the external dependency.
 *
 * @param {any} fn                    Plugin function `(fastify, opts) => …`, or
 *                                    a module namespace with it as `default`
 * @param {string | PluginOptions} [options]
 *   A semver range string (shorthand for `{ fastify: range }`) or a
 *   full options object.
 * @returns {Function} The same function, decorated with plugin metadata.
 *
 * @typedef {object} PluginOptions
 * @property {string} [name]          Display name. Auto-generated from
 *                                    `fn.name` when omitted.
 * @property {string} [fastify]       Semver range the plugin is compatible
 *                                    with (e.g. `'>=4'`). Fastify checks
 *                                    this at register time.
 * @property {string[]} [decorators]  Decorators the plugin expects to
 *                                    exist before it runs.
 * @property {string[]} [dependencies] Plugins that must be registered
 *                                    before this one.
 * @property {boolean} [encapsulate]  When `true`, the plugin stays
 *                                    encapsulated (skip-override = false).
 *                                    Default `false` (skip override).
 */
export function fastifyPlugin(fn, options) {
  if (fn && fn.default !== undefined) {
    fn = fn.default;
  }

  if (!isFunction(fn)) {
    throw new TypeError(`fastifyPlugin expects a function, instead got '${typeof fn}'`);
  }

  /** @type {PluginOptions} */
  let opts;
  if (isString(options)) {
    opts = { fastify: options };
  } else if (isObject(options)) {
    opts = { ...options };
  } else {
    opts = {};
  }

  if (!opts.name) {
    opts.name = (fn.name || 'anonymous') + '-auto-' + counter++;
  }

  const plugin = /** @type {any} */ (fn);
  plugin[Symbol.for('skip-override')] = opts.encapsulate !== true;
  plugin[Symbol.for('fastify.display-name')] = opts.name;
  plugin[Symbol.for('plugin-meta')] = opts;

  if (!plugin.default) {
    plugin.default = fn;
  }

  return fn;
}
