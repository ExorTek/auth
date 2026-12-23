#!/usr/bin/env node
// Resolve every `@exortek/*` import in the fenced code blocks of the docs
// against the BUILT packages. Fails when a sample imports a subpath that does
// not exist, a named export that a subpath does not provide, or a member of a
// namespace import (`import * as x` / `const x = require(...)`) that is absent.
//
// Run after `yarn build`:  node scripts/docs/imports-check.mjs
// Scope: web/content/**/*.mdx, the root README.md, docs/*.md and every
// packages/*/README.md. CHANGELOG files describe history and are skipped.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const BASE = pathToFileURL(join(ROOT, 'package.json')).href;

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
files.push(join(ROOT, 'README.md'));
for (const pkg of readdirSync(join(ROOT, 'packages'))) {
  const readme = join(ROOT, 'packages', pkg, 'README.md');
  try {
    if (statSync(readme).isFile()) files.push(readme);
  } catch {
    // package without a README
  }
}

const cache = new Map();
async function load(spec) {
  if (!cache.has(spec)) {
    let result;
    try {
      result = { ns: await import(import.meta.resolve(spec, BASE)) };
    } catch (err) {
      result = { err: `${err.code ?? ''} ${String(err.message).split('\n')[0]}`.trim() };
    }
    cache.set(spec, result);
  }
  return cache.get(spec);
}

const IMPORT_RE =
  /import\s+([^;]*?)\s+from\s+['"](@exortek\/[^'"]+)['"]|(?:const|let|var)\s+([^=;]*?)\s*=\s*(?:await\s+import|require)\(\s*['"](@exortek\/[^'"]+)['"]\s*\)/g;
const CODE_LANG = /^(js|jsx|ts|tsx|javascript|typescript|mjs|cjs|)$/;

const problems = [];
let blocks = 0;
let imports = 0;

async function checkBlock(file, firstLine, code) {
  IMPORT_RE.lastIndex = 0;
  let m;
  while ((m = IMPORT_RE.exec(code))) {
    const clause = (m[1] ?? m[3]).trim();
    const spec = m[2] ?? m[4];
    // `@exortek/shared` is private and never published: samples that show it
    // are contributor docs, not user docs.
    if (spec.startsWith('@exortek/shared')) continue;
    imports++;
    const line = firstLine + code.slice(0, m.index).split('\n').length - 1;
    const at = `${relative(ROOT, file)}:${line}`;
    const mod = await load(spec);
    if (mod.err) {
      problems.push(`${at}  ${spec}  cannot be resolved (${mod.err})`);
      continue;
    }
    const names = [];
    const brace = /\{([^}]*)\}/.exec(clause.replace(/\/\*[\s\S]*?\*\//g, ''));
    if (brace) {
      for (const part of brace[1].split(',')) {
        const name = part
          .trim()
          .replace(/^type\s+/, '')
          .split(/\s+as\s+|\s*:\s*/)[0]
          .trim();
        if (name && name !== '...') names.push(name);
      }
    }
    for (const name of names) {
      if (!(name in mod.ns)) problems.push(`${at}  ${spec}  has no export '${name}'`);
    }
    let nsName = /\*\s+as\s+(\w+)/.exec(clause)?.[1] ?? null;
    if (m[3] && !brace && /^\w+$/.test(clause)) nsName = clause;
    const def = !m[3] && /^(\w+)\s*(,|$)/.exec(clause)?.[1];
    if (def && def !== 'type' && !('default' in mod.ns)) {
      problems.push(`${at}  ${spec}  has no default export (imported as '${def}')`);
    }
    if (nsName) {
      const seen = new Set();
      const member = new RegExp(`(?<![\\w.])${nsName}\\.(\\w+)`, 'g');
      let mm;
      while ((mm = member.exec(code))) {
        if (seen.has(mm[1])) continue;
        seen.add(mm[1]);
        if (!(mm[1] in mod.ns)) problems.push(`${at}  ${spec}  has no member '${nsName}.${mm[1]}'`);
      }
    }
  }
}

for (const file of files) {
  const lines = readFileSync(file, 'utf8').split('\n');
  let open = null;
  for (let i = 0; i < lines.length; i++) {
    const fence = /^\s*(```+|~~~+)\s*([\w-]*)/.exec(lines[i]);
    if (!fence) {
      if (open) open.body.push(lines[i]);
      continue;
    }
    if (!open) {
      open = { lang: fence[2], start: i + 2, body: [] };
      continue;
    }
    blocks++;
    if (CODE_LANG.test(open.lang)) await checkBlock(file, open.start, open.body.join('\n'));
    open = null;
  }
}

console.log(`docs imports: ${files.length} files, ${blocks} code blocks, ${imports} @exortek imports`);
if (problems.length > 0) {
  console.error(`${problems.length} problem(s):`);
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
console.log('every documented import resolves');
