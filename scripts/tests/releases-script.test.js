/**
 * `scripts/releases.sh` against a throwaway repository, with `gh` and `npm`
 * replaced by stubs on PATH. The stubs log every call; `npm view` answers with
 * the `gitHead` in STUB_GITHEAD, or E404 when STUB_NPM_404 is set.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync, execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../releases.sh', import.meta.url));

const GH = `#!/usr/bin/env bash
echo "gh $*" >> "$STUB_LOG"
case "$1 $2" in
  "auth status") exit 0 ;;
  "release view") exit 1 ;;
  "release create") exit 0 ;;
esac
exit 2
`;

const NPM = `#!/usr/bin/env bash
echo "npm $*" >> "$STUB_LOG"
if [[ -n "\${STUB_NPM_404:-}" ]]; then
  echo "npm error code E404" >&2
  exit 1
fi
printf '%s\\n' "\${STUB_GITHEAD:-}"
`;

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'releases-sh-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'bin');
  const repo = join(dir, 'repo');
  mkdirSync(bin);
  mkdirSync(join(repo, 'packages', 'a'), { recursive: true });
  writeFileSync(join(bin, 'gh'), GH);
  writeFileSync(join(bin, 'npm'), NPM);
  chmodSync(join(bin, 'gh'), 0o755);
  chmodSync(join(bin, 'npm'), 0o755);
  writeFileSync(join(repo, 'packages', 'a', 'package.json'), JSON.stringify({ name: '@x/a', version: '1.0.0' }));
  writeFileSync(join(repo, 'packages', 'a', 'CHANGELOG.md'), '# @x/a\n\n## 1.0.0\n\n- first\n');
  const git = (...args) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim();
  git('init', '-q');
  git('add', '.');
  git('commit', '-q', '-m', 'init');
  const sha = git('rev-parse', 'HEAD');
  const log = join(dir, 'calls.log');

  const run = (args, env) => {
    const result = spawnSync('bash', [script, ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}`, STUB_LOG: log, ...env },
    });
    const calls = existsSync(log) ? readFileSync(log, 'utf8') : '';
    rmSync(log, { force: true });
    return { ...result, calls };
  };
  return { sha, run };
}

test('a dry run exits 0 and creates nothing', t => {
  const { sha, run } = setup(t);
  const result = run([], { STUB_GITHEAD: sha });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /would create: @x\/a@1\.0\.0/);
  assert.doesNotMatch(result.calls, /release create/);
});

test('--apply exits 0 and tags the published commit', t => {
  const { sha, run } = setup(t);
  const result = run(['--apply'], { STUB_GITHEAD: sha });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.calls, new RegExp(`gh release create @x/a@1\\.0\\.0 .*--target ${sha}`));
});

test('--apply refuses a package published from another commit', t => {
  const { run } = setup(t);
  const result = run(['--apply'], { STUB_GITHEAD: 'f'.repeat(40) });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /refuse: @x\/a@1\.0\.0 was published from fffffff/);
  assert.doesNotMatch(result.calls, /release create/);
});

test('--apply skips a version that is not on npm', t => {
  const { run } = setup(t);
  const result = run(['--apply'], { STUB_NPM_404: '1' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /skip \(not on npm\): @x\/a@1\.0\.0/);
  assert.doesNotMatch(result.calls, /release create/);
});

test('--apply warns and tags HEAD when npm has no gitHead', t => {
  const { sha, run } = setup(t);
  const result = run(['--apply'], { STUB_GITHEAD: '' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /npm has no gitHead/);
  assert.match(result.calls, new RegExp(`--target ${sha}`));
});
