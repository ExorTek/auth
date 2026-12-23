#!/usr/bin/env node
// Rewrite the supported-versions table in SECURITY.md from packages/*/package.json,
// so the table follows every version bump. Runs as part of `yarn changeset:ver`.
//
//   node scripts/security-table.mjs           # rewrite SECURITY.md
//   node scripts/security-table.mjs --check   # exit 1 when the table is stale

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT = new URL('../', import.meta.url);
const START = '<!-- supported-versions:start -->';
const END = '<!-- supported-versions:end -->';

/** @returns {{ name: string, major: string }[]} published packages, sorted by name */
export const publishedPackages = () =>
  readdirSync(new URL('packages/', ROOT))
    .map(dir => JSON.parse(readFileSync(new URL(`packages/${dir}/package.json`, ROOT), 'utf8')))
    .filter(pkg => !pkg.private)
    .map(pkg => ({ name: pkg.name, major: pkg.version.split('.')[0] }))
    .sort((a, b) => a.name.localeCompare(b.name));

/** The table block, padded the way prettier formats a markdown table. */
export const renderTable = () => {
  const rows = publishedPackages().map(({ name, major }) => [`\`${name}\``, `\`${major}.x\` — current`]);
  const header = ['Package', 'Supported'];
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map(r => r[i].length)));
  const line = cells => `| ${cells.map((c, i) => c.padEnd(widths[i])).join(' | ')} |`;
  return [START, line(header), `| ${widths.map(w => '-'.repeat(w)).join(' | ')} |`, ...rows.map(line), END].join('\n');
};

/** SECURITY.md with its table block replaced. */
export const updatedSecurityMd = text => {
  const from = text.indexOf(START);
  const to = text.indexOf(END);
  if (from === -1 || to === -1 || to < from) {
    throw new Error(`SECURITY.md: missing ${START} / ${END} markers`);
  }
  return text.slice(0, from) + renderTable() + text.slice(to + END.length);
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const file = new URL('SECURITY.md', ROOT);
  const text = readFileSync(file, 'utf8');
  const next = updatedSecurityMd(text);
  if (process.argv.includes('--check')) {
    if (next !== text) {
      console.error('SECURITY.md supported-versions table is stale: run node scripts/security-table.mjs');
      process.exit(1);
    }
  } else if (next !== text) {
    writeFileSync(file, next);
    console.log('SECURITY.md supported-versions table updated');
  }
}
