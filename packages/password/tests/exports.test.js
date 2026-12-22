import { it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// The public names of every entry in package.json `exports`. A name that
// appears here by accident is a public API; one that disappears is a break.
const ENTRIES = {
  '.': [
    '../src/index.js',
    [
      'ErrorCode',
      'PasswordError',
      'alphabets',
      'argon2',
      'assertPolicy',
      'bcrypt',
      'constantTimeVerify',
      'createDecoy',
      'createHistory',
      'createLimiter',
      'createPepper',
      'generate',
      'identifyAlgorithm',
      'needsRehash',
      'parseHash',
      'passphrase',
      'password',
      'pbkdf2',
      'policy',
      'presets',
      'scrypt',
      'serialiseHash',
      'strength',
      'verify',
    ],
  ],
  './scrypt': ['../src/algorithms/scrypt.js', ['hash', 'needsRehash', 'scryptDefaults', 'verify']],
  './pbkdf2': [
    '../src/algorithms/pbkdf2.js',
    ['hash', 'needsRehash', 'pbkdf2Defaults', 'pbkdf2OwaspIterations', 'verify'],
  ],
  './argon2': ['../src/algorithms/argon2.js', ['argon2Defaults', 'hash', 'needsRehash', 'verify']],
  './bcrypt': ['../src/algorithms/bcrypt.js', ['bcryptDefaults', 'hash', 'needsRehash', 'verify', 'verifyDetailed']],
  './strength': ['../src/strength.js', ['strength']],
  './generate': ['../src/generate.js', ['alphabets', 'generate', 'passphrase']],
  './policy': ['../src/policy.js', ['assertPolicy', 'policy']],
  './hibp': ['../src/hibp.js', ['createHibpClient']],
};

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

it('every package.json entry has its export list pinned', () => {
  const subpaths = Object.keys(pkg.exports).filter(key => key !== './package.json');
  assert.deepEqual(Object.keys(ENTRIES).sort(), subpaths.sort());
});

for (const [subpath, [source, names]] of Object.entries(ENTRIES)) {
  it(`${subpath} exports exactly the pinned names`, async () => {
    assert.deepEqual(Object.keys(await import(source)).sort(), [...names].sort());
  });
}
