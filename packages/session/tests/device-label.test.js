import { test } from 'node:test';
import assert from 'node:assert/strict';

import { deriveDeviceLabel } from '../src/device-label.js';

const CASES = [
  ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) Version/17.4 Safari/604.1', 'iPhone (iOS 17.4) · Safari'],
  ['Mozilla/5.0 (iPad; CPU OS 16_2 like Mac OS X) Version/16.2 Safari/604.1', 'iPad (iOS 16.2) · Safari'],
  ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0 Safari/537.36', 'Mac (macOS 10.15.7) · Chrome'],
  ['Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/126.0 Mobile Safari/537.36', 'Android 14 · Chrome'],
  ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0 Safari/537.36 Edg/126.0', 'Windows 10/11 · Edge'],
  ['Mozilla/5.0 (Windows NT 6.3) Chrome/100.0 Safari/537.36 OPR/86.0', 'Windows 8.1 · Opera'],
  ['Mozilla/5.0 (Windows NT 6.2; rv:100.0) Gecko/20100101 Firefox/100.0', 'Windows 8 · Firefox'],
  ['Mozilla/5.0 (Windows NT 6.1; rv:100.0) Gecko/20100101 Firefox/100.0', 'Windows 7 · Firefox'],
  ['Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0', 'Linux · Firefox'],
  ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/126.0 Safari/537.36', 'ChromeOS · Chrome'],
  ['curl/8.6.0', 'curl'],
  ['HTTPie/3.2.2', 'HTTPie'],
  ['PostmanRuntime/7.39.0', 'Postman'],
];

test('deriveDeviceLabel names every pattern it knows', () => {
  for (const [ua, label] of CASES) {
    assert.equal(deriveDeviceLabel(ua), label, ua);
  }
});

test('deriveDeviceLabel: unknown agents are cut to 40 characters, non-strings give an empty label', () => {
  assert.equal(deriveDeviceLabel('MyAgent/1.0'), 'MyAgent/1.0');
  assert.equal(deriveDeviceLabel('x'.repeat(50)), `${'x'.repeat(37)}...`);
  for (const value of [undefined, null, '', 5]) {
    assert.equal(deriveDeviceLabel(value), '');
  }
});
