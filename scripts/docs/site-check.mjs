#!/usr/bin/env node
// Checks the built docs site (run after `yarn web:build`, from the repo root).
//
//   node scripts/docs/site-check.mjs
//
// "Last updated on …": every page carries the commit time of its own .mdx
// file. Nextra 4.6.1 reuses one compiler per worker and stamped every page
// with the time of the first file that worker compiled; the patch in
// .yarn/patches/nextra-npm-4.6.1-*.patch fixes it, this keeps it fixed. Needs
// the git history of web/content (a shallow clone gives every page one time).
//
// Then it starts `next start` on a free local port and checks how the server
// answers: see the checks in serverChecks below.

import { execFileSync, spawn } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const content = join(root, 'web/content');
const app = join(root, 'web/.next/server/app');

if (!existsSync(app)) {
  console.error('web/.next/server/app not found: run `yarn web:build` first');
  process.exit(1);
}

/** @param {string} dir @returns {string[]} */
function mdxFiles(dir) {
  return readdirSync(dir).flatMap(entry => {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) return mdxFiles(path);
    return entry.endsWith('.mdx') ? [path] : [];
  });
}

/** Built HTML of a content file: web/content/jwt/index.mdx → server/app/jwt.html. */
function builtPage(file) {
  const route = relative(content, file)
    .replace(/\.mdx$/, '')
    .replace(/(^|\/)index$/, '');
  return join(app, `${route || 'index'}.html`);
}

const problems = [];

for (const file of mdxFiles(content)) {
  const rel = relative(root, file);
  const html = builtPage(file);
  if (!existsSync(html)) {
    problems.push(`${rel}: no built page at ${relative(root, html)}`);
    continue;
  }
  const page = readFileSync(html, 'utf8');
  const stamp = page.match(/<time dateTime="([^"]+)"/)?.[1];
  const committed = execFileSync('git', ['log', '-1', '--format=%cI', '--', rel], {
    cwd: root,
    encoding: 'utf8',
  }).trim();
  // A file without a commit yet (local edit) has no time to compare.
  if (committed && (!stamp || Math.abs(Date.parse(stamp) - Date.parse(committed)) > 60_000)) {
    problems.push(`${rel}: "Last updated" says ${stamp ?? 'nothing'}, last commit is ${committed}`);
  }
}

/** Every file under dir, relative to it. */
function listFiles(dir) {
  return readdirSync(dir, { recursive: true }).filter(path => statSync(join(dir, path)).isFile());
}

/** @param {(url: string) => Promise<void>} run */
async function withServer(run) {
  const port = await new Promise(resolve => {
    const probe = createServer().listen(0, '127.0.0.1', () => {
      const { port } = /** @type {import('node:net').AddressInfo} */ (probe.address());
      probe.close(() => resolve(port));
    });
  });
  const next = join(root, 'node_modules/next/dist/bin/next');
  const server = spawn(process.execPath, [next, 'start', '-H', '127.0.0.1', '-p', String(port)], {
    cwd: join(root, 'web'),
    stdio: 'ignore',
  });
  const url = `http://127.0.0.1:${port}`;
  try {
    for (let i = 0; ; i++) {
      try {
        await fetch(url, { method: 'HEAD' });
        break;
      } catch (err) {
        if (i === 100) throw err;
        await new Promise(resolve => setTimeout(resolve, 200));
      }
    }
    await run(url);
  } finally {
    server.kill();
  }
}

const serverChecks = [
  // A path that is no docs page gets the static 404: no render, no new
  // entry in the incremental cache, nothing marked cacheable for a year.
  async url => {
    // The first request of a fresh server writes its own files; warm it up.
    await (await fetch(url)).arrayBuffer();
    const before = listFiles(join(root, 'web/.next/server')).length;
    const res = await fetch(`${url}/no-such-page-${Date.now()}`);
    await res.arrayBuffer();
    if (res.status !== 404) problems.push(`unknown path answered ${res.status}, expected 404`);
    if (/s-maxage/.test(res.headers.get('cache-control') ?? '')) {
      problems.push(`unknown path is cacheable: ${res.headers.get('cache-control')}`);
    }
    const after = listFiles(join(root, 'web/.next/server')).length;
    if (after !== before) problems.push(`unknown path wrote ${after - before} file(s) into .next/server`);
  },
];

await withServer(async url => {
  for (const check of serverChecks) await check(url);
});

if (problems.length) {
  console.error(`site check: ${problems.length} problem(s)`);
  for (const line of problems) console.error(`  ${line}`);
  process.exit(1);
}
console.log('site check: built pages ok');
