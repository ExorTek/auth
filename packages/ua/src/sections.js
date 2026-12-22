import { applyRulesFiltered, buildHintIndex } from './internal/engine.js';
import { sanitizeUA, majorize } from './internal/helpers.js';
import { browserRules } from './internal/regexes/browser.js';
import { osRules } from './internal/regexes/os.js';
import { deviceRules } from './internal/regexes/device.js';
import { engineRules } from './internal/regexes/engine.js';
import { cpuRules } from './internal/regexes/cpu.js';

// Pre-build hint indices at module load (one-time cost)
const browserHints = buildHintIndex(browserRules);
const osHints = buildHintIndex(osRules);
const deviceHints = buildHintIndex(deviceRules);
const engineHints = buildHintIndex(engineRules);
const cpuHints = buildHintIndex(cpuRules);

export function runBrowser(/** @type {string} */ safe, /** @type {string} */ lower) {
  const raw = applyRulesFiltered(safe, lower, browserRules, browserHints);
  if (raw.version) {
    raw.major = majorize(raw.version);
  }
  return {
    name: raw.name,
    version: raw.version,
    major: raw.major,
    type: raw.type,
  };
}

export function runOS(/** @type {string} */ safe, /** @type {string} */ lower) {
  const raw = applyRulesFiltered(safe, lower, osRules, osHints);
  return { name: raw.name, version: raw.version };
}

export function runDevice(/** @type {string} */ safe, /** @type {string} */ lower) {
  const raw = applyRulesFiltered(safe, lower, deviceRules, deviceHints);
  return { type: raw.type, vendor: raw.vendor, model: raw.model };
}

export function runEngine(/** @type {string} */ safe, /** @type {string} */ lower) {
  const raw = applyRulesFiltered(safe, lower, engineRules, engineHints);
  return { name: raw.name, version: raw.version };
}

export function runCPU(/** @type {string} */ safe, /** @type {string} */ lower) {
  const raw = applyRulesFiltered(safe, lower, cpuRules, cpuHints);
  return { architecture: raw.architecture };
}

/**
 * Parse only the browser portion.
 *
 * @param {string} ua
 * @returns {import('./index.js').BrowserResult}
 */
export function parseBrowser(ua) {
  const safe = sanitizeUA(ua);
  return runBrowser(safe, safe.toLowerCase());
}

/**
 * Parse only the OS portion.
 *
 * @param {string} ua
 * @returns {import('./index.js').OSResult}
 */
export function parseOS(ua) {
  const safe = sanitizeUA(ua);
  return runOS(safe, safe.toLowerCase());
}

/**
 * Parse only the device portion.
 *
 * @param {string} ua
 * @returns {import('./index.js').DeviceResult}
 */
export function parseDevice(ua) {
  const safe = sanitizeUA(ua);
  return runDevice(safe, safe.toLowerCase());
}

/**
 * Parse only the engine portion.
 *
 * @param {string} ua
 * @returns {import('./index.js').EngineResult}
 */
export function parseEngine(ua) {
  const safe = sanitizeUA(ua);
  return runEngine(safe, safe.toLowerCase());
}

/**
 * Parse only the CPU portion.
 *
 * @param {string} ua
 * @returns {import('./index.js').CPUResult}
 */
export function parseCPU(ua) {
  const safe = sanitizeUA(ua);
  return runCPU(safe, safe.toLowerCase());
}
