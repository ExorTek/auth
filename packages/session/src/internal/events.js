/**
 * Run a caller's event callback. Its errors are swallowed: the app's telemetry
 * pipeline must not be able to bring down a login flow.
 *
 * @param {Function | undefined} callback
 * @param {...unknown} args
 */
export async function fire(callback, ...args) {
  if (typeof callback !== 'function') {
    return;
  }
  try {
    await callback(...args);
  } catch {
    // Deliberately ignored.
  }
}
