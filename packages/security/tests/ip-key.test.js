import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ipKey } from '../src/middleware/ip-key.js';

test('ipKey: the default rate-limit key of each address form', () => {
  const cases = [
    ['203.0.113.7', 64, '203.0.113.7'],
    ['::ffff:203.0.113.7', 64, '203.0.113.7'],
    ['::ffff:cb00:7107', 64, '203.0.113.7'],
    ['64:ff9b::203.0.113.7', 64, '203.0.113.7'],
    ['64:ff9b::c633:6463', 64, '198.51.100.99'],
    ['fe80::1%eth0', 64, 'fe80:0:0:0:0:0:0:0/64'],
    ['2001:db8:1:2:3:4:5:6', 64, '2001:db8:1:2:0:0:0:0/64'],
    ['2001:db8:1:2:3:4:5:6', 56, '2001:db8:1:0:0:0:0:0/56'],
    ['2001:db8:1:2ff:3:4:5:6', 56, '2001:db8:1:200:0:0:0:0/56'],
    ['2001:db8:1:2:3:4:5:6', 48, '2001:db8:1:0:0:0:0:0/48'],
    ['2001:db8::1.2.3.4', 64, '2001:db8:0:0:0:0:0:0/64'],
    ['garbage', 64, 'garbage'],
    ['', 64, undefined],
    [undefined, 64, undefined],
  ];
  for (const [ip, subnet, expected] of cases) {
    assert.equal(ipKey(ip, subnet), expected, `${ip} /${subnet}`);
  }
});

test('ipKey: two IPv4 clients behind NAT64 keep separate keys', () => {
  assert.notEqual(ipKey('64:ff9b::203.0.113.7', 64), ipKey('64:ff9b::198.51.100.99', 64));
  assert.notEqual(ipKey('::ffff:cb00:7107', 64), ipKey('::ffff:c633:6463', 64));
});
