import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { parse, clearCache } from '../src/index.js';
import { UA_MAX_LENGTH } from '../src/internal/constants.js';

// Sec-CH-UA-Form-Factors is a structured-field list of strings (`"Tablet", "XR"`),
// not a brand list with `;v=` versions.
const DESKTOP_UA = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120';

const deviceType = (value, extra = {}) =>
  parse(DESKTOP_UA, { headers: { 'sec-ch-ua-form-factors': value, ...extra } }).device.type;

describe('sec-ch-ua-form-factors', () => {
  beforeEach(() => clearCache());

  const cases = [
    ['"Tablet"', 'tablet'],
    ['"Tablet", "XR"', 'tablet'],
    ['"XR","Tablet"', 'xr'],
    ['"Mobile"', 'mobile'],
    ['"Automotive"', 'embedded'],
    ['"Watch"', 'wearable'],
    ['"EInk"', 'tablet'],
    ['"Desktop"', undefined],
    ['"Desktop", "XR"', 'xr'],
    ['\\"Tablet\\"', 'tablet'],
    ['"Foo"', undefined],
    ['"Foo", "Tablet"', 'tablet'],
    ['', undefined],
    ['""', undefined],
    [', ,', undefined],
    ['Tablet', undefined],
    ['"Tablet', undefined],
    ['"__proto__"', undefined],
  ];
  for (const [value, expected] of cases) {
    it(`maps ${JSON.stringify(value)} to ${expected}`, () => {
      assert.equal(deviceType(value), expected);
    });
  }

  it('overrides the type implied by sec-ch-ua-mobile', () => {
    assert.equal(deviceType('"Tablet"', { 'sec-ch-ua-mobile': '?1' }), 'tablet');
  });

  it('leaves sec-ch-ua-mobile in charge when no form factor maps', () => {
    assert.equal(deviceType('"Desktop"', { 'sec-ch-ua-mobile': '?1' }), 'mobile');
  });

  it('ignores entries past the input cap', () => {
    assert.equal(deviceType(`${'"Foo",'.padEnd(UA_MAX_LENGTH, ' ')}"Tablet"`), undefined);
  });
});
