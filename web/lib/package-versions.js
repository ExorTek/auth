import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// The site documents the packages in this repository, so the versions it names
// are read from packages/*/package.json at build time. `next build` runs from
// web/; fall back to the repo root for tools that run from there.
const packagesDir = () => {
  const fromWeb = join(process.cwd(), '..', 'packages');
  return existsSync(fromWeb) ? fromWeb : join(process.cwd(), 'packages');
};

/** @returns {{ name: string, short: string, version: string }[]} published packages, sorted by name */
export function packageVersions() {
  const dir = packagesDir();
  return readdirSync(dir)
    .filter(entry => existsSync(join(dir, entry, 'package.json')))
    .map(entry => ({ entry, pkg: JSON.parse(readFileSync(join(dir, entry, 'package.json'), 'utf8')) }))
    .filter(({ pkg }) => !pkg.private)
    .map(({ entry, pkg }) => ({ name: pkg.name, short: entry, version: pkg.version }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** A short key that changes whenever any documented version changes. */
export function versionsKey() {
  let hash = 0;
  for (const ch of packageVersions()
    .map(p => `${p.name}@${p.version}`)
    .join(',')) {
    hash = (hash * 31 + ch.charCodeAt(0)) | 0;
  }
  return (hash >>> 0).toString(36);
}
