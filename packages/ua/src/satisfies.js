import { isObject, isString } from '@exortek/shared/predicates';

import { assertObject, invalidArgument } from './internal/guards.js';

const BROWSER_ALIASES = {
  chrome: ['chrome', 'mobile chrome', 'chrome webview', 'chrome headless'],
  firefox: ['firefox', 'mobile firefox', 'firefox focus'],
  safari: ['safari', 'mobile safari'],
  edge: ['edge'],
  opera: ['opera', 'opera mini', 'opera mobile'],
  samsung: ['samsung internet'],
  ie: ['ie'],
};

/**
 * Compare a parse result against version conditions.
 *
 *   import { parse, satisfies } from '@exortek/ua';
 *
 *   const r = parse(ua);
 *   satisfies(r, { chrome: '>=120', firefox: '>=115' });
 *   satisfies(r, { mobile: { safari: '>=16' } });
 *
 * @param {import('./index.js').UAResult} result
 * @param {Record<string, string|Record<string, string>>} conditions
 * @returns {boolean}
 * @throws {import('./errors.js').UaError} `INVALID_ARGUMENT` for a wrongly shaped result or conditions.
 */
export function satisfies(result, conditions) {
  assertObject(result, 'satisfies.result');
  assertConditions(conditions);
  const browser = result.browser;
  if (!browser?.name) {
    return false;
  }
  const bName = browser.name.toLowerCase();
  const bMajor = parseInt(/** @type {string} */ (browser.major), 10);
  if (isNaN(bMajor)) {
    return false;
  }

  for (const [key, val] of Object.entries(conditions)) {
    if (isObject(val)) {
      const deviceType = key.toLowerCase();
      const currentType = result.device?.type;
      if (currentType !== deviceType && !(deviceType === 'desktop' && !currentType)) {
        continue;
      }
      for (const [bKey, bVal] of Object.entries(val)) {
        if (matchBrowserName(bName, bKey) && evalCondition(bMajor, bVal)) {
          return true;
        }
      }
    } else {
      if (matchBrowserName(bName, key) && evalCondition(bMajor, val)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Every condition is checked before the first comparison, so a bad one fails
 * for every User-Agent and not only for the browser it names.
 *
 * @param {Record<string, string|Record<string, string>>} conditions
 */
function assertConditions(conditions) {
  assertObject(conditions, 'satisfies.conditions');
  for (const [key, val] of Object.entries(conditions)) {
    if (isString(val)) {
      continue;
    }
    if (!isObject(val)) {
      throw invalidArgument(`satisfies.conditions.${key} must be a string or an object`);
    }
    for (const [browser, condition] of Object.entries(val)) {
      if (!isString(condition)) {
        throw invalidArgument(`satisfies.conditions.${key}.${browser} must be a string`);
      }
    }
  }
}

function matchBrowserName(/** @type {string} */ actual, /** @type {string} */ target) {
  const t = target.toLowerCase();
  if (actual === t) {
    return true;
  }
  return BROWSER_ALIASES[/** @type {keyof typeof BROWSER_ALIASES} */ (t)]?.includes(actual) || false;
}

function evalCondition(/** @type {number} */ major, /** @type {string} */ condition) {
  const m = condition.match(/^([><=!]+)\s*(\d+)$/);
  if (!m) {
    return false;
  }
  const [, op, numStr] = m;
  const num = parseInt(numStr, 10);
  switch (op) {
    case '>=':
      return major >= num;
    case '>':
      return major > num;
    case '<=':
      return major <= num;
    case '<':
      return major < num;
    case '=':
    case '==':
      return major === num;
    case '!=':
      return major !== num;
    default:
      return false;
  }
}
