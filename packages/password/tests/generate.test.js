import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generate, passphrase, alphabets } from '../src/generate.js';
import { DEFAULT_WORDS } from '../src/internal/passphrase-words.js';

test('generate: default length 24', () => {
  const pw = generate();
  assert.equal(pw.length, 24);
});

test('generate: honours length option', () => {
  assert.equal(generate({ length: 8 }).length, 8);
  assert.equal(generate({ length: 128 }).length, 128);
});

test('generate: crockford alphabet excludes 0/O/1/I/L', () => {
  const pw = generate({ length: 200, alphabet: 'crockford' });
  assert.doesNotMatch(pw, /[01OIL]/);
});

test('generate: named alphabet lookup', () => {
  const hex = generate({ length: 32, alphabet: 'hex' });
  assert.match(hex, /^[0-9a-f]{32}$/);
});

test('generate: custom alphabet', () => {
  const pw = generate({ length: 40, alphabet: 'AB' });
  assert.match(pw, /^[AB]{40}$/);
});

test('generate: two calls produce different output', () => {
  assert.notEqual(generate({ length: 24 }), generate({ length: 24 }));
});

test('generate: rough distribution across a small alphabet', () => {
  // With 5000 characters over a 2-symbol alphabet, each should appear
  // within a wide statistical window. Not a rigorous test — just a
  // smoke check that the RNG isn't stuck on one value.
  const pw = generate({ length: 1000, alphabet: 'AB' });
  const a = (pw.match(/A/g) ?? []).length;
  const b = (pw.match(/B/g) ?? []).length;
  assert.ok(a > 400 && a < 600, `A count ${a} outside expected window`);
  assert.ok(b > 400 && b < 600, `B count ${b} outside expected window`);
});

test('generate: rejects invalid length', () => {
  assert.throws(() => generate({ length: 0 }));
  assert.throws(() => generate({ length: 2048 }));
  assert.throws(() => generate({ length: 1.5 }));
});

test('generate: rejects invalid alphabet', () => {
  assert.throws(() => generate({ alphabet: 'x' }));
  assert.throws(() => generate({ alphabet: 42 }));
});

test('alphabets object is frozen', () => {
  assert.ok(Object.isFrozen(alphabets));
});

test('passphrase: default 8 words separated by - (64 bits from the 256-word list)', () => {
  const p = passphrase();
  assert.equal(p.split('-').length, 8);
});

test('passphrase: default list has exactly 256 unique lowercase words, so each carries 8 bits', () => {
  assert.equal(DEFAULT_WORDS.length, 256);
  assert.equal(new Set(DEFAULT_WORDS).size, DEFAULT_WORDS.length);
  for (const word of DEFAULT_WORDS) {
    assert.match(word, /^[a-z]+$/);
  }
});

test('passphrase: custom separator + words', () => {
  const p = passphrase({ words: 4, separator: ' ' });
  assert.equal(p.split(' ').length, 4);
});

test('passphrase: capitalize flag', () => {
  const p = passphrase({ words: 4, capitalize: true });
  for (const w of p.split('-')) {
    assert.match(w, /^[A-Z]/);
  }
});

test('passphrase: rejects too-small wordlist', () => {
  assert.throws(() => passphrase({ wordList: ['a', 'b', 'c'] }));
});

test('passphrase: two calls produce different output', () => {
  assert.notEqual(passphrase(), passphrase());
});

test('passphrase: wordList with an empty or non-string word → INVALID_ARGUMENT, not a TypeError', () => {
  const base = Array.from({ length: 200 }, (_, i) => `word${i}`);
  for (const bad of ['', 42, null, undefined]) {
    const list = [...base];
    list[5] = bad;
    assert.throws(
      () => passphrase({ wordList: list, capitalize: true }),
      err => err.name === 'PasswordError' && err.code === 'INVALID_ARGUMENT',
    );
  }
});

test('passphrase: wordList with duplicate words is rejected', () => {
  const list = Array.from({ length: 200 }, (_, i) => `word${i}`);
  list[10] = list[11];
  assert.throws(
    () => passphrase({ wordList: list }),
    err => err.code === 'INVALID_ARGUMENT',
  );
});

test('generate: rejects an alphabet that repeats a character', () => {
  assert.throws(() => generate({ alphabet: 'aaaaaaab' }), /must not repeat/);
});

test('generate: samples whole code points from an astral alphabet', () => {
  const out = generate({ alphabet: '😀😁😂🤣', length: 40 });
  assert.equal([...out].length, 40);
  assert.doesNotMatch(out, /[\ud800-\udbff](?![\udc00-\udfff])/);
});

test('generate: an inherited property name is not a named alphabet', () => {
  assert.throws(() => generate({ alphabet: 'constructor' }));
  assert.throws(() => generate({ alphabet: 'toString' }));
});

const invalidArgument = message => err =>
  err.name === 'PasswordError' && err.code === 'INVALID_ARGUMENT' && message.test(err.message);

test('generate: length below 8 is rejected', () => {
  for (const length of [1, 4, 7]) {
    assert.throws(
      () => generate({ length }),
      invalidArgument(
        new RegExp(
          `^generate\\.options\\.length must be at least 8 \\(pass allowShort: true for shorter\\); got ${length}$`,
        ),
      ),
    );
  }
  assert.throws(() => generate({ length: 4, allowShort: false }), invalidArgument(/at least 8/));
});

test('generate: allowShort permits lengths down to 1', () => {
  assert.equal(generate({ length: 1, allowShort: true }).length, 1);
  assert.equal(generate({ length: 7, allowShort: true }).length, 7);
  assert.throws(() => generate({ length: 0, allowShort: true }), invalidArgument(/\[1, 1024\]/));
});

test('generate: allowShort must be a boolean', () => {
  for (const allowShort of ['true', 1, null]) {
    assert.throws(() => generate({ allowShort }), invalidArgument(/generate\.options\.allowShort/));
  }
});
