#!/usr/bin/env node
// Every documentation page must carry a `description` in its frontmatter: the
// site uses it for the meta description, search results and link previews.
// Fails when a page has no leading frontmatter block, or when the block has no
// `description` line or an empty one. Length is not checked.
//
//   node scripts/docs/descriptions-check.mjs
// Scope: web/content/**/*.mdx.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));

const files = [];
const walk = dir => {
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry.startsWith('.')) continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) walk(path);
    else if (entry.endsWith('.mdx')) files.push(path);
  }
};
walk(join(ROOT, 'web/content'));

// The frontmatter is the block between a first line of `---` and the next
// line of `---`. A description is empty when its value is blank or an empty
// quoted string.
const description = source => {
  const lines = source.split(/\r?\n/);
  if (lines[0] !== '---') return undefined;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i] === '---') return undefined;
    const match = /^description:(.*)$/.exec(lines[i]);
    if (match)
      return match[1]
        .trim()
        .replace(/^(['"])(.*)\1$/, '$2')
        .trim();
  }
  return undefined;
};

const missing = files.filter(file => !description(readFileSync(file, 'utf8'))).map(file => relative(ROOT, file));

if (missing.length > 0) {
  console.error(`${missing.length} page(s) without a frontmatter description:`);
  for (const file of missing.sort()) console.error(`  ${file}`);
  process.exit(1);
}
console.log(`all ${files.length} pages have a description`);
