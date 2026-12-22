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
      'OtpError',
      'backupCodes',
      'backupPresets',
      'compareBackupCode',
      'consumeBackupCode',
      'decodeSecret',
      'enroll',
      'generateSecret',
      'hashBackupCode',
      'hashBackupCodes',
      'hotp',
      'normalizeBackupCode',
      'parseProvisioningUri',
      'provisioningUri',
      'remainingSeconds',
      'resynchronize',
      'totp',
      'verifyBackupCode',
      'verifyHashedBackupCode',
      'verifyHotp',
      'verifyTotp',
      'verifyTotpDetailed',
    ],
  ],
  './totp': ['../src/totp.js', ['remainingSeconds', 'totp', 'verifyTotp', 'verifyTotpDetailed']],
  './hotp': ['../src/hotp.js', ['hotp', 'resynchronize', 'verifyHotp']],
  './backup': [
    '../src/backup.js',
    [
      'backupCodes',
      'backupPresets',
      'compareBackupCode',
      'consumeBackupCode',
      'hashBackupCode',
      'hashBackupCodes',
      'normalizeBackupCode',
      'verifyBackupCode',
      'verifyHashedBackupCode',
    ],
  ],
  './uri': ['../src/uri.js', ['parseProvisioningUri', 'provisioningUri']],
  './enroll': ['../src/enroll.js', ['enroll']],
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
