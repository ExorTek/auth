/**
 * Repository documents restate facts that live in package.json files: the
 * peers each package needs, the sibling packages it depends on, the scripts a
 * contributor runs. A hand-kept copy drifts the moment a manifest changes, so
 * each copy is checked against its source here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const read = path => readFileSync(join(root, path), 'utf8');

const manifests = readdirSync(join(root, 'packages'))
  .map(dir => JSON.parse(read(`packages/${dir}/package.json`)))
  .filter(pkg => !pkg.private);
const short = name => name.replace('@exortek/', '');
const rootScripts = JSON.parse(read('package.json')).scripts;

/** Packages whose peerDependencies include any of the given peers. */
function packagesPeeringOn(peers) {
  return manifests
    .filter(pkg => peers.some(peer => peer in (pkg.peerDependencies ?? {})))
    .map(pkg => short(pkg.name))
    .sort();
}

test('the site does not call the packages zero-dependency', () => {
  const files = [];
  const walk = dir => {
    for (const entry of readdirSync(join(root, dir))) {
      const path = `${dir}/${entry}`;
      if (statSync(join(root, path)).isDirectory()) walk(path);
      else if (/\.(jsx?|mjs)$/.test(entry)) files.push(path);
    }
  };
  walk('web/app');
  for (const file of files) {
    assert.doesNotMatch(read(file), /zero-dependency/i, file);
  }
  assert.doesNotMatch(read('web/content/index.mdx'), /<h3>Zero-dependency/, 'web/content/index.mdx');
});

test('README peer table names the real peers and the packages that declare them', () => {
  const rows = new Map();
  for (const line of read('README.md').split('\n')) {
    const cells = line.split('|').map(cell => cell.trim());
    if (cells.length < 5 || !cells[1].startsWith('`')) continue;
    rows.set(
      cells[1],
      cells[3]
        .split('·')
        .map(name => name.trim())
        .sort(),
    );
  }
  const expected = [
    ['`ioredis` **or** `redis`', ['ioredis', 'redis']],
    ['`express` **or** `fastify`', ['express', 'fastify']],
    ['`argon2` / `bcryptjs`', ['argon2', 'bcryptjs']],
    ['`@fastify/cookie`', ['@fastify/cookie']],
  ];
  for (const [row, peers] of expected) {
    assert.ok(rows.has(row), `README.md has no peer row ${row}`);
    assert.deepEqual(rows.get(row), packagesPeeringOn(peers), row);
  }
});

test('AGENTS.md lists exactly the cross-package runtime dependencies the manifests declare', () => {
  const agents = read('AGENTS.md');
  const section = agents.slice(agents.indexOf('**Sanctioned cross-package runtime edges.**'));
  const documented = new Map();
  for (const match of section.matchAll(/^- `(@exortek\/[a-z0-9-]+)` → ([\s\S]+?) —/gm)) {
    documented.set(match[1], match[2]);
  }
  for (const pkg of manifests) {
    const siblings = Object.keys(pkg.dependencies ?? {}).filter(dep => dep.startsWith('@exortek/'));
    if (siblings.length === 0) {
      assert.ok(!documented.has(pkg.name), `${pkg.name} has no sibling dependency but AGENTS.md lists one`);
      continue;
    }
    assert.ok(documented.has(pkg.name), `${pkg.name} depends on ${siblings.join(', ')}; AGENTS.md does not say so`);
    if (pkg.name === '@exortek/auth') continue; // "every published package"
    const named = [...documented.get(pkg.name).matchAll(/`(@exortek\/[a-z0-9-]+)`/g)].map(m => m[1]).sort();
    assert.deepEqual(named, siblings.sort(), pkg.name);
  }
});

test('AGENTS.md draws no dependency arrows of its own (ARCHITECTURE.md owns the layering)', () => {
  // A code-block line such as `crypto → jwk → jws`; prose that wraps after an arrow carries backticks.
  assert.doesNotMatch(read('AGENTS.md'), /^[a-z-]+(?: \(umbrella\))? → [^`\n]*$/m);
});

test('every `yarn <script>` the contributor documents names a root script or a Yarn command', () => {
  const yarnCommands = new Set(['install', 'npm', 'workspace', 'workspaces', 'patch', 'patch-commit']);
  for (const doc of ['AGENTS.md', 'CONTRIBUTING.md', '.github/pull_request_template.md']) {
    for (const [, script] of read(doc).matchAll(/`yarn ([a-z][a-z:-]*)/g)) {
      assert.ok(script in rootScripts || yarnCommands.has(script), `${doc}: yarn ${script} does not exist`);
    }
  }
});

test('the verify chain quoted in AGENTS.md and the PR template names every step of the script', () => {
  const steps = rootScripts.verify.split('&&').map(step => step.trim().replace(/^yarn /, ''));
  const words = { 'format:check': 'format', 'lint:packages': 'publint', 'coverage:shared': 'coverage' };
  for (const doc of ['AGENTS.md', '.github/pull_request_template.md']) {
    const text = read(doc);
    const quoted = text.match(/`yarn verify` [^\n]*\n?[^\n]*/)[0];
    for (const step of steps) {
      assert.ok(quoted.includes(words[step] ?? step), `${doc}: verify chain omits ${step}`);
    }
  }
});

test('CONTRIBUTING.md local gate builds before it runs the CI chain', () => {
  const contributing = read('CONTRIBUTING.md');
  const gate = contributing.slice(contributing.indexOf('local gate'));
  const block = gate.slice(gate.indexOf('```'), gate.indexOf('```', gate.indexOf('```') + 3));
  assert.match(block, /yarn build[\s\S]*yarn verify/);
});
