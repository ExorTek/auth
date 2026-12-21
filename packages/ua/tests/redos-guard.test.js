import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parse } from '../src/index.js';
import { UA_MAX_LENGTH } from '../src/internal/constants.js';

// Some rule regexes are polynomial (recheck flags the Samsung TV, `droid.+aft`,
// `droid .+?; ... safari` and `mozilla/... rv:... gecko` tables). They are
// harmless only because the input is capped, so the cap is part of the contract.
// Generous on purpose: a shared CI runner can be several times slower than a
// laptop, while a real ReDoS on a capped input still costs seconds.
const BUDGET_MS = 500;

function timed(fn) {
  const start = process.hrtime.bigint();
  fn();
  return Number(process.hrtime.bigint() - start) / 1e6;
}

describe('ua input cap keeps polynomial rules cheap', () => {
  it('UA_MAX_LENGTH stays at or below 500', () => {
    assert.ok(UA_MAX_LENGTH <= 500, `UA_MAX_LENGTH is ${UA_MAX_LENGTH}`);
  });

  const hostile = {
    'droid .+?; … safari': `Mozilla/5.0 (Linux; Android 10; ${'droid ;'.repeat(100)} safari`,
    'droid.+aft': `Mozilla/5.0 droid${'a'.repeat(480)}`,
    'mozilla … rv: … gecko': `Mozilla/5.0 rv:${' '.repeat(470)}gecko`,
    'samsung smart-tv': `SMART-TV; ${'Samsung '.repeat(60)}`,
  };
  for (const [name, ua] of Object.entries(hostile)) {
    it(`parse() stays under ${BUDGET_MS} ms: ${name}`, () => {
      assert.ok(timed(() => parse(ua)) < BUDGET_MS);
    });
  }

  it('an enormous UA is cut to the cap before any rule runs', () => {
    const ua = `Mozilla/5.0 rv:${' '.repeat(300_000)}gecko`;
    assert.ok(timed(() => parse(ua)) < BUDGET_MS);
  });

  it('client-hint values are capped as well', () => {
    const big = `"Brand";v="1", ${'"x";v="1", '.repeat(200_000)}`;
    const ms = timed(() =>
      parse('Mozilla/5.0 (X11; Linux x86_64) Chrome/120', {
        headers: { 'sec-ch-ua': big, 'sec-ch-ua-full-version-list': big, 'sec-ch-ua-platform': big },
      }),
    );
    assert.ok(ms < BUDGET_MS, `${ms} ms`);
  });
});
