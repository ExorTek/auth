import { isString } from '@exortek/shared/predicates';

/**
 * The path portion of a configured endpoint URL (absolute or already a path).
 *
 * @param {unknown} url
 * @returns {string}
 */
export function pathOf(url) {
  if (!isString(url)) {
    return '/';
  }
  try {
    return new URL(url).pathname;
  } catch {
    return url.startsWith('/') ? url : `/${url}`;
  }
}
