import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { expandIpv6Groups, normalizeIp, readRequestIp, stripZone, unmapIpv4 } from '../src/ip.js';

describe('normalizeIp', () => {
  it('unwraps IPv4-mapped addresses and drops the zone id', () => {
    assert.equal(normalizeIp('::ffff:203.0.113.5'), '203.0.113.5');
    assert.equal(normalizeIp('::FFFF:203.0.113.5%en0'), '203.0.113.5');
    assert.equal(normalizeIp('fe80::1%en0'), 'fe80::1');
    assert.equal(normalizeIp('203.0.113.5'), '203.0.113.5');
  });

  it('keeps the two steps separate', () => {
    assert.equal(stripZone('::ffff:1.2.3.4%en0'), '::ffff:1.2.3.4');
    assert.equal(unmapIpv4('fe80::1%en0'), 'fe80::1%en0');
  });
});

describe('expandIpv6Groups', () => {
  const cases = [
    ['::', '0000:0000:0000:0000:0000:0000:0000:0000'],
    ['::1', '0000:0000:0000:0000:0000:0000:0000:0001'],
    ['1::', '0001:0000:0000:0000:0000:0000:0000:0000'],
    ['2001:DB8::a', '2001:0DB8:0000:0000:0000:0000:0000:000a'],
    ['64:ff9b::1.2.3.4', '0064:ff9b:0000:0000:0000:0000:0102:0304'],
    ['1:2:3:4:5:6:7::', '0001:0002:0003:0004:0005:0006:0007:0000'],
  ];
  for (const [input, expected] of cases) {
    it(input, () => assert.equal(expandIpv6Groups(input).join(':'), expected));
  }
});

describe('readRequestIp', () => {
  it('prefers req.ip, then the socket peer', () => {
    assert.equal(readRequestIp({ ip: '1.1.1.1', socket: { remoteAddress: '2.2.2.2' } }), '1.1.1.1');
    assert.equal(readRequestIp({ ip: '', socket: { remoteAddress: '2.2.2.2' } }), '2.2.2.2');
    assert.equal(readRequestIp({}, { remoteAddress: '3.3.3.3' }), '3.3.3.3');
    assert.equal(readRequestIp({}), undefined);
    assert.equal(readRequestIp(undefined), undefined);
  });
});
