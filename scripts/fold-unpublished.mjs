#!/usr/bin/env node
/**
 * Fold a `changeset version` bump into a release that never reached npm.
 *
 * When a version PR has merged but its release has not been published, the
 * next `changeset version` bumps every package again (3.0.0 -> 4.0.0) and
 * writes a second CHANGELOG section for a version npm will never see. For each
 * package whose pre-bump version (read from `--base`, default HEAD) is not on
 * npm, this script:
 *
 * - resets `version` in its package.json to the pre-bump version;
 * - merges the new CHANGELOG section into the unpublished one, kind by kind
 *   (Major / Minor / Patch Changes), and drops the new heading;
 * - collapses "Updated dependencies" into one entry that names the versions
 *   that will actually ship;
 * - rewrites any explicit dependency range in another manifest that points at
 *   the bumped version (`workspace:^` ranges need nothing).
 *
 * Packages whose pre-bump version is on npm keep their normal bump.
 *
 * "Not on npm" means an E404 from `npm view`; any other failure aborts the run
 * before a file is written (see `readNpmView`).
 *
 * `yarn changeset:ver` runs it between `changeset version` and
 * `scripts/security-table.mjs`. By hand:
 *   node scripts/fold-unpublished.mjs              # query npm, rewrite files
 *   node scripts/fold-unpublished.mjs --base <ref>
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const KINDS = ['Major Changes', 'Minor Changes', 'Patch Changes'];
const DEP_FIELDS = ['dependencies', 'peerDependencies', 'optionalDependencies', 'devDependencies'];

/**
 * @typedef {{ preamble: string, kinds: Map<string, string[]>, deps: Map<string, string> }} Section
 */

/** Blank lines that hold only spaces (changesets writes `  `) become empty. */
const tidy = text =>
  text
    .split('\n')
    .map(line => (line.trim() === '' ? '' : line))
    .join('\n')
    .trimEnd();

/**
 * Split a CHANGELOG into its title block and `## <version>` sections.
 * @param {string} text
 * @returns {{ head: string, sections: { version: string, body: string }[] }}
 */
export function splitChangelog(text) {
  const parts = text.split(/^## /m);
  const head = parts.shift() ?? '';
  const sections = parts.map(part => {
    const nl = part.indexOf('\n');
    return { version: part.slice(0, nl).trim(), body: part.slice(nl + 1) };
  });
  return { head, sections };
}

/**
 * @param {string} body the text under a `## <version>` heading
 * @returns {Section}
 */
export function parseSection(body) {
  const [preamble, ...subs] = body.split(/^### /m);
  /** @type {Map<string, string[]>} */
  const kinds = new Map();
  /** @type {Map<string, string>} */
  const deps = new Map();
  for (const sub of subs) {
    const nl = sub.indexOf('\n');
    const kind = sub.slice(0, nl).trim();
    if (!KINDS.includes(kind)) throw new Error(`unknown CHANGELOG heading: ### ${kind}`);
    const entries = kinds.get(kind) ?? [];
    for (const raw of sub.slice(nl + 1).split(/^(?=- )/m)) {
      const entry = tidy(raw);
      if (!entry) continue;
      if (/^- Updated dependencies\b/.test(entry)) {
        for (const [, name, version] of entry.matchAll(/^ {2}- (@?[^@\s]+)@(\S+)$/gm)) deps.set(name, version);
        continue;
      }
      if (!entry.startsWith('- '))
        throw new Error(`text outside a list entry under ### ${kind}: ${entry.slice(0, 60)}`);
      entries.push(entry);
    }
    kinds.set(kind, entries);
  }
  return { preamble: tidy(preamble).trimStart(), kinds, deps };
}

/**
 * @param {string} version
 * @param {Section} section
 */
export function renderSection(version, { preamble, kinds, deps }) {
  let out = `## ${version}\n\n`;
  if (preamble) out += `${preamble}\n\n`;
  for (const kind of KINDS) {
    const entries = [...(kinds.get(kind) ?? [])];
    if (kind === 'Patch Changes' && deps.size > 0) {
      const names = [...deps.keys()].sort();
      entries.push(['- Updated dependencies', ...names.map(n => `  - ${n}@${deps.get(n)}`)].join('\n'));
    }
    if (entries.length) out += `### ${kind}\n\n${entries.join('\n')}\n\n`;
  }
  return out;
}

/**
 * Merge the section for `to` into the section for `from`.
 *
 * @param {string} text the CHANGELOG after `changeset version`
 * @param {{ from: string, to: string, versions: Map<string, string> }} opts
 *   `versions` maps every folded package name to the version it ships at.
 * @returns {string}
 */
export function foldChangelog(text, { from, to, versions }) {
  const { head, sections } = splitChangelog(text);
  const iNew = sections.findIndex(s => s.version === to);
  const iOld = sections.findIndex(s => s.version === from);
  if (iNew !== 0) throw new Error(`expected ## ${to} as the newest section`);
  if (iOld !== 1) throw new Error(`expected ## ${from} right below ## ${to}`);
  const added = parseSection(sections[iNew].body);
  const kept = parseSection(sections[iOld].body);

  const kinds = new Map(kept.kinds);
  for (const [kind, entries] of added.kinds) kinds.set(kind, [...(kinds.get(kind) ?? []), ...entries]);
  const deps = new Map();
  for (const [name, version] of [...kept.deps, ...added.deps]) deps.set(name, versions.get(name) ?? version);

  const merged = renderSection(from, { preamble: kept.preamble, kinds, deps });
  const rest = sections.slice(2).map(s => `## ${s.version}\n${s.body}`);
  const out = head + merged + rest.join('');

  // Nothing may be dropped or reworded: every entry of both sections is in the result verbatim.
  for (const { kinds: k } of [added, kept]) {
    for (const entry of [...k.values()].flat()) {
      if (!out.includes(entry)) throw new Error(`fold lost an entry: ${entry.slice(0, 80)}`);
    }
  }
  // A breaking entry may only sit under Major Changes.
  for (const [kind, entries] of kinds) {
    if (kind === 'Major Changes') continue;
    const hit = entries.find(e => /\*\*(Breaking|Behaviou?r changes?)\b/.test(e));
    if (hit) throw new Error(`breaking entry under ${kind}: ${hit.slice(0, 80)}`);
  }
  return out;
}

/**
 * Point explicit ranges at the folded versions. `workspace:^` / `workspace:*`
 * carry no version and stay as they are.
 *
 * @param {Record<string, any>} manifest
 * @param {Map<string, { from: string, to: string }>} folds
 * @returns {boolean} whether anything changed
 */
export function foldRanges(manifest, folds) {
  let changed = false;
  for (const field of DEP_FIELDS) {
    for (const [name, range] of Object.entries(manifest[field] ?? {})) {
      const fold = folds.get(name);
      if (!fold || typeof range !== 'string' || !range.includes(fold.to)) continue;
      manifest[field][name] = range.replaceAll(fold.to, fold.from);
      changed = true;
    }
  }
  return changed;
}

/**
 * Read the result of `npm view <name>@<version> version --json`.
 *
 * Only an E404 from the registry means "not published". Anything else (a
 * network error, a registry outage, an auth failure, output that does not
 * name the version) throws: folding a release that is on npm would rewrite a
 * shipped CHANGELOG section and reset a version npm already has, so the fold
 * fails closed.
 *
 * @param {{ status: number | null, stdout: string, error?: Error }} result
 * @param {string} name
 * @param {string} version
 * @returns {boolean} true when `name@version` is on npm, false on E404
 */
export function readNpmView({ status, stdout, error }, name, version) {
  const spec = `${name}@${version}`;
  if (error) throw new Error(`npm view ${spec} did not run: ${error.message}`, { cause: error });
  let parsed;
  try {
    parsed = stdout.trim() === '' ? undefined : JSON.parse(stdout);
  } catch {
    throw new Error(`npm view ${spec}: unreadable output (exit ${status}): ${stdout.slice(0, 200)}`);
  }
  if (status === 0 && parsed === version) return true;
  const code = parsed?.error?.code;
  if (status !== 0 && code === 'E404') return false;
  const detail = code ? `${code}: ${parsed.error.summary ?? ''}` : `output ${JSON.stringify(parsed) ?? '(none)'}`;
  throw new Error(`npm view ${spec} failed (exit ${status}, ${detail}); not folding`);
}

const isOnNpm = (name, version) =>
  readNpmView(
    spawnSync('npm', ['view', `${name}@${version}`, 'version', '--json'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }),
    name,
    version,
  );

/**
 * @param {{ root: string, base: string, published?: (name: string, version: string) => boolean }} opts
 * @returns {{ name: string, from: string, to: string }[]} the packages folded
 */
export function foldWorkspace({ root, base, published = isOnNpm }) {
  const packagesDir = join(root, 'packages');
  const dirs = readdirSync(packagesDir).filter(d => existsSync(join(packagesDir, d, 'package.json')));
  const manifests = dirs.map(dir => {
    const file = join(packagesDir, dir, 'package.json');
    const now = JSON.parse(readFileSync(file, 'utf8'));
    const before = JSON.parse(
      execFileSync('git', ['show', `${base}:packages/${dir}/package.json`], { cwd: root, encoding: 'utf8' }),
    );
    return { dir, file, now, before };
  });

  /** @type {Map<string, { from: string, to: string }>} */
  const folds = new Map();
  for (const { now, before } of manifests) {
    if (now.private || now.version === before.version) continue;
    if (!published(now.name, before.version)) folds.set(now.name, { from: before.version, to: now.version });
  }
  const versions = new Map([...folds].map(([name, f]) => [name, f.from]));

  for (const { dir, file, now } of manifests) {
    const fold = folds.get(now.name);
    let changed = foldRanges(now, folds);
    if (fold) {
      now.version = fold.from;
      changed = true;
      const log = join(packagesDir, dir, 'CHANGELOG.md');
      writeFileSync(log, foldChangelog(readFileSync(log, 'utf8'), { ...fold, versions }));
    }
    if (changed) writeFileSync(file, `${JSON.stringify(now, null, 2)}\n`);
  }

  const web = join(root, 'web', 'package.json');
  if (existsSync(web)) {
    const manifest = JSON.parse(readFileSync(web, 'utf8'));
    if (foldRanges(manifest, folds)) writeFileSync(web, `${JSON.stringify(manifest, null, 2)}\n`);
  }
  return [...folds].map(([name, f]) => ({ name, ...f }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const i = process.argv.indexOf('--base');
  const base = i === -1 ? 'HEAD' : process.argv[i + 1];
  const root = fileURLToPath(new URL('../', import.meta.url));
  let folded;
  try {
    folded = foldWorkspace({ root, base });
  } catch (err) {
    console.error(`fold-unpublished: ${err instanceof Error ? err.message : err}`);
    console.error(
      'Nothing was folded; the `changeset version` changes are as it left them. Re-run `node scripts/fold-unpublished.mjs && node scripts/security-table.mjs` once npm answers.',
    );
    process.exit(1);
  }
  for (const { name, from, to } of folded) console.log(`${name}: ${to} folded into unpublished ${from}`);
  if (!folded.length) console.log('nothing to fold');
}
