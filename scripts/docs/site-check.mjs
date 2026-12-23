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

// Head metadata: the home title carries the brand once; the 404 page is not
// indexed and does not claim the home page as its canonical URL.
{
  const home = readFileSync(join(app, 'index.html'), 'utf8');
  const title = home.match(/<title>([^<]*)<\/title>/)?.[1] ?? '';
  if (title.split('@exortek/auth').length !== 2) problems.push(`home title repeats the brand: ${title}`);
  const notFound = readFileSync(join(app, '_not-found.html'), 'utf8');
  if (/rel="canonical"/.test(notFound)) problems.push('404 page declares a canonical URL');
  if (/<meta name="robots" content="index/.test(notFound)) problems.push('404 page asks to be indexed');
}

// The home page headings go down one level at a time (h1 → h2), so a screen
// reader's heading list has no gap. Guides keep Nextra's <Steps> (### only).
{
  const levels = [...readFileSync(join(app, 'index.html'), 'utf8').matchAll(/<h([1-6])[\s>]/g)].map(m => Number(m[1]));
  for (let i = 1; i < levels.length; i++) {
    if (levels[i] > levels[i - 1] + 1) {
      problems.push(`home page heading jumps from h${levels[i - 1]} to h${levels[i]}`);
      break;
    }
  }
}

// The feedback link opens the documentation issue template. Blank issues are
// disabled, so the theme's default (a blank issue labelled "feedback", a label
// the repository does not define) lands on the chooser without the page.
{
  const page = readFileSync(join(app, 'jwt.html'), 'utf8');
  if (/issues\/new\?title=|labels=feedback/.test(page)) problems.push('feedback link opens a blank issue');
  if (!page.includes('issues/new?template=documentation.yml')) problems.push('no feedback link to the docs template');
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
    const slug = `no-such-page-${Date.now()}`;
    const res = await fetch(`${url}/${slug}`);
    await res.arrayBuffer();
    if (res.status !== 404) problems.push(`unknown path answered ${res.status}, expected 404`);
    if (/s-maxage/.test(res.headers.get('cache-control') ?? '')) {
      problems.push(`unknown path is cacheable: ${res.headers.get('cache-control')}`);
    }
    await new Promise(resolve => setTimeout(resolve, 500));
    const cached = listFiles(join(root, 'web/.next')).filter(path => path.includes(slug));
    if (cached.length) problems.push(`unknown path was cached: ${cached.join(', ')}`);
  },
  // The share image is drawn only for a docs page, from that page's own title
  // and description; caller-supplied text is never drawn under the logo.
  async url => {
    const free = await fetch(`${url}/og?title=Anything&desc=at+all`);
    await free.arrayBuffer();
    if (free.status !== 404) problems.push(`/og with free text answered ${free.status}, expected 404`);
    const unknown = await fetch(`${url}/og?path=/no-such-page`);
    await unknown.arrayBuffer();
    if (unknown.status !== 404) problems.push(`/og for an unknown path answered ${unknown.status}, expected 404`);
    const page = await fetch(`${url}/og?path=/jwt/sign`);
    await page.arrayBuffer();
    if (page.status !== 200 || page.headers.get('content-type') !== 'image/png') {
      problems.push(`/og?path=/jwt/sign answered ${page.status} ${page.headers.get('content-type')}`);
    }
    if (!/immutable/.test(page.headers.get('cache-control') ?? '')) {
      problems.push(`/og image is not cacheable: ${page.headers.get('cache-control')}`);
    }
    const html = readFileSync(join(app, 'jwt/sign.html'), 'utf8');
    if (!html.includes('/og?path=%2Fjwt%2Fsign'))
      problems.push('/jwt/sign does not point its share image at /og?path=');
  },
  // Response headers: HSTS and nosniff come from the app, not only from a
  // CDN setting outside the repository; no framework banner; the full CSP is
  // reported (Report-Only) beside the enforced framing / base / object policy.
  async url => {
    const res = await fetch(`${url}/jwt`);
    await res.arrayBuffer();
    const { headers } = res;
    if (!/max-age=\d+/.test(headers.get('strict-transport-security') ?? '')) {
      problems.push('no Strict-Transport-Security header');
    }
    if (headers.get('x-content-type-options') !== 'nosniff') problems.push('no X-Content-Type-Options: nosniff');
    if (headers.has('x-powered-by')) problems.push(`X-Powered-By is sent: ${headers.get('x-powered-by')}`);
    if (!/frame-ancestors 'none'/.test(headers.get('content-security-policy') ?? '')) {
      problems.push('enforced CSP lost frame-ancestors');
    }
    if (!/default-src 'self'/.test(headers.get('content-security-policy-report-only') ?? '')) {
      problems.push('no Content-Security-Policy-Report-Only with default-src');
    }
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
