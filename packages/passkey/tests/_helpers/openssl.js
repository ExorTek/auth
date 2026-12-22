/** Shared setup for the tests that mint certificates with the openssl CLI. */
import { after } from 'node:test';
import { execSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const HAS_OPENSSL = (() => {
  try {
    execSync('openssl version', { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

/**
 * A scratch directory unique to this run, removed when the test file ends.
 * Unique so parallel test runs never share key or certificate files.
 *
 * @param {string} name
 * @returns {string}  `''` without openssl
 */
export function makeWorkDir(name) {
  if (!HAS_OPENSSL) {
    return '';
  }
  const dir = mkdtempSync(join(tmpdir(), `${name}-`));
  after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
