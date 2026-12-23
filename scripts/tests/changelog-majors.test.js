/**
 * A change that breaks callers ships as a major. Changesets marks such entries
 * with "**Breaking" or "**Behaviour change" in their text; filed as minor or
 * patch, a caret range pulls them into existing installs unannounced. Checked
 * twice: on the pending changesets, and on the newest section of every
 * CHANGELOG (what the next publish ships).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';

const root = new URL('../../', import.meta.url);
const BREAKING = /\*\*(Breaking|Behaviou?r changes?)\b/;

test('a pending changeset marked as breaking bumps every package it names as major', () => {
  const dir = new URL('.changeset/', root);
  for (const file of readdirSync(dir).filter(f => f.endsWith('.md') && f !== 'README.md')) {
    const text = readFileSync(new URL(file, dir), 'utf8');
    const [, front = '', body = ''] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text) ?? [];
    if (!BREAKING.test(body)) continue;
    for (const [, name, bump] of front.matchAll(/^\s*['"]([^'"]+)['"]\s*:\s*(\w+)/gm)) {
      assert.equal(bump, 'major', `${file}: ${name} is marked as breaking but bumps ${bump}`);
    }
  }
});

test('the newest CHANGELOG section lists breaking entries under Major Changes only', () => {
  const packages = new URL('packages/', root);
  for (const name of readdirSync(packages)) {
    const file = new URL(`${name}/CHANGELOG.md`, packages);
    if (!existsSync(file)) continue;
    const newest = readFileSync(file, 'utf8').split(/^## /m)[1] ?? '';
    for (const part of newest.split(/^### /m).slice(1)) {
      if (part.startsWith('Major Changes')) continue;
      for (const entry of part.split(/^- /m).slice(1)) {
        assert.doesNotMatch(entry, BREAKING, `${name}: breaking entry outside Major Changes: ${entry.slice(0, 80)}`);
      }
    }
  }
});
