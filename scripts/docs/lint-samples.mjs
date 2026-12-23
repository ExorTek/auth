#!/usr/bin/env node
// Fail on code samples in the docs that teach an unsafe pattern this
// repository has already had to fix once. Only fenced code blocks are
// scanned, so prose that explains why a pattern is wrong is not flagged.
//
//   node scripts/docs/lint-samples.mjs

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));

const RULES = [
  {
    pattern: /app\.set\(\s*['"]trust proxy['"]\s*,\s*true\s*\)|trustProxy\s*:\s*true/,
    why: 'trust proxy `true` takes the client-written left-most X-Forwarded-For entry; use a hop count or the proxy CIDRs',
  },
  {
    pattern: /alg\s*:\s*\[\s*(?:alg|header\.alg|\w+\.alg)\s*\]/,
    why: 'the alg allowlist must be configuration, never read from the token header',
  },
  {
    pattern: /findById\(\s*req\.body\.userId\s*\)/,
    why: 'a later login step must read the user from a server-issued proof, not from the request body',
  },
];

const files = [];
const walk = (dir, test) => {
  for (const entry of readdirSync(dir)) {
    if (entry === 'node_modules' || entry === 'dist' || entry.startsWith('.')) continue;
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) walk(path, test);
    else if (test(entry)) files.push(path);
  }
};
walk(join(ROOT, 'web/content'), name => name.endsWith('.mdx') || name.endsWith('.md'));
walk(join(ROOT, 'docs'), name => name.endsWith('.md'));
for (const pkg of readdirSync(join(ROOT, 'packages'))) {
  const dir = join(ROOT, 'packages', pkg);
  try {
    if (statSync(join(dir, 'README.md')).isFile()) files.push(join(dir, 'README.md'));
  } catch {
    // no README
  }
  try {
    walk(join(dir, 'examples'), name => /\.(m?js|cjs)$/.test(name));
  } catch {
    // no examples
  }
}
files.push(join(ROOT, 'README.md'));

const problems = [];
for (const file of files) {
  const lines = readFileSync(file, 'utf8').split('\n');
  const isCode = /\.(m?js|cjs)$/.test(file);
  let inFence = isCode;
  for (let i = 0; i < lines.length; i++) {
    if (!isCode && /^\s*(```|~~~)/.test(lines[i])) {
      inFence = !inFence;
      continue;
    }
    if (!inFence) continue;
    for (const rule of RULES) {
      if (rule.pattern.test(lines[i])) problems.push(`${relative(ROOT, file)}:${i + 1}  ${rule.why}`);
    }
  }
}

console.log(`docs samples: ${files.length} files scanned for ${RULES.length} unsafe patterns`);
if (problems.length > 0) {
  console.error(`${problems.length} problem(s):`);
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
console.log('no unsafe sample pattern found');
