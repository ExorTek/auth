/**
 * `scripts/fold-unpublished.mjs`: a `changeset version` run on top of a major
 * that never reached npm must not produce a second major. The new CHANGELOG
 * section folds into the unpublished one and the version is reset; packages
 * already on npm keep their bump.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { foldChangelog, foldRanges, foldWorkspace, parseSection, readNpmView } from '../fold-unpublished.mjs';

const UNPUBLISHED = `# @exortek/x

## 3.0.0

First release of the 3.x line; upgrade notes: https://example.test/x/upgrading

### Major Changes

- aaa: **Breaking:** old break.

### Patch Changes

- bbb: old fix.

  Second paragraph.
- Updated dependencies
  - @exortek/y@2.0.0

## 2.0.0

### Major Changes

- ccc: shipped.
`;

const BUMPED = UNPUBLISHED.replace(
  '## 3.0.0',
  `## 4.0.0

### Major Changes

- ddd: New thing.

  - **Breaking:** new break.

### Minor Changes

- eee: new feature.

### Patch Changes

- fff: new fix.
- Updated dependencies [ddd]
- Updated dependencies [fff]
  - @exortek/y@3.0.0
  - @exortek/z@5.1.0

## 3.0.0`,
);

const versions = new Map([['@exortek/y', '2.0.0']]);

test('the new section folds into the unpublished one, kind by kind', () => {
  const out = foldChangelog(BUMPED, { from: '3.0.0', to: '4.0.0', versions });
  assert.doesNotMatch(out, /^## 4\.0\.0/m);
  assert.equal(out.match(/^## 3\.0\.0$/gm)?.length, 1);
  const section = out.split(/^## /m)[1];
  assert.match(out, /^## 3\.0\.0\n\nFirst release of the 3\.x line/m);
  const parsed = parseSection(section.slice(section.indexOf('\n') + 1));
  assert.deepEqual(parsed.kinds.get('Major Changes'), [
    '- aaa: **Breaking:** old break.',
    '- ddd: New thing.\n\n  - **Breaking:** new break.',
  ]);
  assert.deepEqual(parsed.kinds.get('Minor Changes'), ['- eee: new feature.']);
  assert.deepEqual(parsed.kinds.get('Patch Changes'), ['- bbb: old fix.\n\n  Second paragraph.', '- fff: new fix.']);
  // one deps entry, at the version that ships; a package that was not folded keeps its bump
  assert.equal(out.match(/Updated dependencies/g)?.length, 1);
  assert.match(section, /- Updated dependencies\n {2}- @exortek\/y@2\.0\.0\n {2}- @exortek\/z@5\.1\.0\n/);
  assert.doesNotMatch(out, /@exortek\/y@3\.0\.0/);
  // older sections untouched
  assert.ok(out.endsWith('## 2.0.0\n\n### Major Changes\n\n- ccc: shipped.\n'));
});

test('a breaking entry filed as minor or patch stops the fold', () => {
  const bad = BUMPED.replace('- eee: new feature.', '- eee: **Behaviour change:** quietly.');
  assert.throws(() => foldChangelog(bad, { from: '3.0.0', to: '4.0.0', versions }), /breaking entry under Minor/);
});

test('the sections must be the bump directly over the unpublished version', () => {
  assert.throws(() => foldChangelog(BUMPED, { from: '2.0.0', to: '4.0.0', versions }), /right below/);
  assert.throws(() => foldChangelog(BUMPED, { from: '3.0.0', to: '9.0.0', versions }), /newest section/);
  assert.throws(
    () => foldChangelog(BUMPED.replace('### Minor', '### Other'), { from: '3.0.0', to: '4.0.0', versions }),
    {
      message: /unknown CHANGELOG heading/,
    },
  );
});

test('explicit ranges move to the folded version, workspace ranges stay', () => {
  const manifest = {
    dependencies: { '@exortek/y': 'workspace:^', '@exortek/w': '^4.0.0' },
    peerDependencies: { '@exortek/w': '^3.0.0 || ^4.0.0', other: '^4.0.0' },
  };
  const folds = new Map([['@exortek/w', { from: '3.0.0', to: '4.0.0' }]]);
  assert.equal(foldRanges(manifest, folds), true);
  assert.deepEqual(manifest, {
    dependencies: { '@exortek/y': 'workspace:^', '@exortek/w': '^3.0.0' },
    peerDependencies: { '@exortek/w': '^3.0.0 || ^3.0.0', other: '^4.0.0' },
  });
  assert.equal(foldRanges({ dependencies: { '@exortek/y': 'workspace:^' } }, folds), false);
});

test('foldWorkspace folds unpublished packages and leaves published ones bumped', () => {
  const root = mkdtempSync(join(tmpdir(), 'fold-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
  const write = (path, content) => {
    mkdirSync(join(root, path, '..'), { recursive: true });
    writeFileSync(join(root, path), content);
  };
  const manifest = (name, version, extra = {}) => `${JSON.stringify({ name, version, ...extra }, null, 2)}\n`;
  try {
    git('init', '-q');
    write(
      'packages/x/package.json',
      manifest('@exortek/x', '3.0.0', { dependencies: { '@exortek/y': 'workspace:^' } }),
    );
    write('packages/x/CHANGELOG.md', UNPUBLISHED);
    write('packages/y/package.json', manifest('@exortek/y', '2.0.0'));
    write('packages/y/CHANGELOG.md', '# @exortek/y\n\n## 2.0.0\n\n### Patch Changes\n\n- y1: shipped.\n');
    write('packages/s/package.json', manifest('@exortek/s', '0.0.0', { private: true }));
    git('add', '.');
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base');

    // what `changeset version` leaves behind
    write(
      'packages/x/package.json',
      manifest('@exortek/x', '4.0.0', { dependencies: { '@exortek/y': 'workspace:^' } }),
    );
    write('packages/x/CHANGELOG.md', BUMPED);
    write('packages/y/package.json', manifest('@exortek/y', '3.0.0'));

    const folded = foldWorkspace({ root, base: 'HEAD', published: name => name === '@exortek/y' });
    assert.deepEqual(folded, [{ name: '@exortek/x', from: '3.0.0', to: '4.0.0' }]);
    assert.equal(JSON.parse(readFileSync(join(root, 'packages/x/package.json'), 'utf8')).version, '3.0.0');
    assert.equal(JSON.parse(readFileSync(join(root, 'packages/y/package.json'), 'utf8')).version, '3.0.0');
    const log = readFileSync(join(root, 'packages/x/CHANGELOG.md'), 'utf8');
    assert.doesNotMatch(log, /^## 4\.0\.0/m);
    // y was published, so x's deps entry keeps y's real bump
    assert.match(log, /- @exortek\/y@3\.0\.0/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// `npm view <spec> version --json` output, as npm 11 prints it.
const npmError = (code, summary) => JSON.stringify({ error: { code, summary, detail: '' } }, null, 2);

test('readNpmView: the version on npm is published, an E404 is not', () => {
  assert.equal(readNpmView({ status: 0, stdout: '"3.0.0"\n' }, '@exortek/x', '3.0.0'), true);
  assert.equal(
    readNpmView({ status: 1, stdout: npmError('E404', 'No match found for version 3.0.0') }, '@exortek/x', '3.0.0'),
    false,
  );
  assert.equal(
    readNpmView({ status: 1, stdout: npmError('E404', 'Not Found - GET …') }, '@exortek/new', '1.0.0'),
    false,
  );
});

test('readNpmView: any failure other than E404 throws instead of reporting "not published"', () => {
  const cases = [
    { status: 1, stdout: npmError('ECONNREFUSED', 'connect ECONNREFUSED') },
    { status: 1, stdout: npmError('ETIMEDOUT', 'request timed out') },
    { status: 1, stdout: npmError('E401', 'Unauthorized') },
    { status: 1, stdout: npmError('E500', 'Internal Server Error') },
    { status: 1, stdout: '' },
    { status: 1, stdout: 'npm error something' },
    { status: 0, stdout: '' },
    { status: 0, stdout: '"2.0.0"' },
    // an E404 must come with a failing exit
    { status: 0, stdout: npmError('E404', 'Not Found') },
    { status: null, stdout: '', error: Object.assign(new Error('spawnSync npm ENOENT'), { code: 'ENOENT' }) },
  ];
  for (const result of cases) {
    assert.throws(
      () => readNpmView(result, '@exortek/x', '3.0.0'),
      /npm view @exortek\/x@3\.0\.0/,
      JSON.stringify(result),
    );
  }
});

test('foldWorkspace writes nothing when the npm lookup fails', () => {
  const root = mkdtempSync(join(tmpdir(), 'fold-'));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
  const write = (path, content) => {
    mkdirSync(join(root, path, '..'), { recursive: true });
    writeFileSync(join(root, path), content);
  };
  const manifest = (name, version) => `${JSON.stringify({ name, version }, null, 2)}\n`;
  try {
    git('init', '-q');
    write('packages/x/package.json', manifest('@exortek/x', '3.0.0'));
    write('packages/x/CHANGELOG.md', UNPUBLISHED);
    git('add', '.');
    git('-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'base');

    write('packages/x/package.json', manifest('@exortek/x', '4.0.0'));
    write('packages/x/CHANGELOG.md', BUMPED);

    const published = () =>
      readNpmView({ status: 1, stdout: npmError('ENOTFOUND', 'getaddrinfo') }, '@exortek/x', '3.0.0');
    assert.throws(() => foldWorkspace({ root, base: 'HEAD', published }), /ENOTFOUND/);
    assert.equal(JSON.parse(readFileSync(join(root, 'packages/x/package.json'), 'utf8')).version, '4.0.0');
    assert.equal(readFileSync(join(root, 'packages/x/CHANGELOG.md'), 'utf8'), BUMPED);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
