#!/usr/bin/env node
/**
 * After a release run: every non-private package must be on npm at the version
 * its manifest carries. A run that stops part-way (registry error, a package
 * without a trusted publisher) leaves the dependencies published and the
 * dependants not; this names the ones still missing so the run can be
 * repeated (versions already on npm are skipped by `--tolerate-republish`).
 *
 * Usage: node scripts/check-published.mjs   (exit 1 and a list when one is missing)
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';

/**
 * @param {string} packagesDir
 * @returns {{ name: string, version: string }[]}
 */
export function publishedPackages(packagesDir) {
  return readdirSync(packagesDir)
    .sort()
    .map(dir => join(packagesDir, dir, 'package.json'))
    .filter(manifest => existsSync(manifest))
    .map(manifest => JSON.parse(readFileSync(manifest, 'utf8')))
    .filter(pkg => !pkg.private)
    .map(({ name, version }) => ({ name, version }));
}

/**
 * @param {{ name: string, version: string }[]} packages
 * @param {(spec: string) => Promise<boolean>} isOnRegistry
 * @param {{ attempts?: number, delayMs?: number }} [options]  retries absorb registry propagation lag
 * @returns {Promise<string[]>}  `name@version` of every package not found
 */
export async function unpublished(packages, isOnRegistry, { attempts = 3, delayMs = 10_000 } = {}) {
  let pending = packages.map(({ name, version }) => `${name}@${version}`);
  for (let attempt = 1; attempt <= attempts && pending.length > 0; attempt++) {
    if (attempt > 1) await sleep(delayMs);
    const found = await Promise.all(pending.map(spec => isOnRegistry(spec)));
    pending = pending.filter((_, i) => !found[i]);
  }
  return pending;
}

/** @param {string} spec */
async function npmHas(spec) {
  try {
    return (
      execFileSync('npm', ['view', spec, 'version'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }).trim() !== ''
    );
  } catch {
    return false;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const packages = publishedPackages(fileURLToPath(new URL('../packages/', import.meta.url)));
  const missing = await unpublished(packages, npmHas);
  if (missing.length > 0) {
    console.error(
      `Not on npm after the publish (${missing.length} of ${packages.length}); run the workflow again, ` +
        `versions already published are skipped:\n  ${missing.join('\n  ')}`,
    );
    process.exit(1);
  }
  console.log(`All ${packages.length} packages are on npm.`);
}
