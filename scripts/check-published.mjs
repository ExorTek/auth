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

const MAX_DELAY_MS = 60_000;

/**
 * @param {{ name: string, version: string }[]} packages
 * @param {(spec: string) => Promise<boolean>} isOnRegistry
 * @param {{ attempts?: number, delayMs?: number, wait?: (ms: number) => Promise<unknown> }} [options]
 *   retries absorb registry propagation lag; the delay doubles from `delayMs` up to 60 s
 * @returns {Promise<string[]>}  `name@version` of every package not found
 */
export async function unpublished(packages, isOnRegistry, { attempts = 10, delayMs = 10_000, wait = sleep } = {}) {
  let pending = packages.map(({ name, version }) => `${name}@${version}`);
  for (let attempt = 1; attempt <= attempts && pending.length > 0; attempt++) {
    if (attempt > 1) {
      const waitMs = Math.min(delayMs * 2 ** (attempt - 2), MAX_DELAY_MS);
      console.log(`still missing ${pending.length}, retrying in ${waitMs / 1000} s`);
      await wait(waitMs);
    }
    const found = await Promise.all(pending.map(spec => isOnRegistry(spec)));
    pending = pending.filter((_, i) => !found[i]);
  }
  return pending;
}

/** @param {string | undefined} raw */
function positiveInt(raw) {
  const trimmed = raw?.trim();
  if (!trimmed || !/^\d+$/.test(trimmed)) return undefined;
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n > 0 ? n : undefined;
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
  const missing = await unpublished(packages, npmHas, {
    attempts: positiveInt(process.env.CHECK_PUBLISHED_ATTEMPTS),
    delayMs: positiveInt(process.env.CHECK_PUBLISHED_DELAY_MS),
  });
  if (missing.length > 0) {
    console.error(
      `Not on npm after the publish (${missing.length} of ${packages.length}); run the workflow again, ` +
        `versions already published are skipped:\n  ${missing.join('\n  ')}`,
    );
    process.exit(1);
  }
  console.log(`All ${packages.length} packages are on npm.`);
}
