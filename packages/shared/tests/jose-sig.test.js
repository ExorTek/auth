import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  registry,
  makeLookupAlg,
  makeCritVerifyAssert,
  makeRequireAllowlist,
  makeAssertAlgAllowed,
  makeSplitCompact,
} from '../src/jose-sig.js';

class TestError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const Code = new Proxy({}, { get: (_, name) => name });
const throwsCode = (fn, code) => assert.throws(fn, err => err instanceof TestError && err.code === code);

test('the table has no `none` entry', () => {
  assert.equal(registry.SUPPORTED.includes('none'), false);
  throwsCode(() => makeLookupAlg(TestError, Code)('none'), 'UNSUPPORTED_ALGORITHM');
});

test('`none` is refused even when the allowlist names it', () => {
  const assertAlgAllowed = makeAssertAlgAllowed(TestError, Code);
  throwsCode(() => assertAlgAllowed('none', ['none']), 'ALGORITHM_NONE_FORBIDDEN');
  throwsCode(() => assertAlgAllowed('HS256', ['ES256']), 'ALGORITHM_MISMATCH');
});

test('a missing or empty allowlist is refused', () => {
  const requireAllowlist = makeRequireAllowlist(TestError, Code);
  for (const options of [undefined, {}, { alg: [] }, { alg: 'ES256' }, { alg: [1] }]) {
    throwsCode(() => requireAllowlist(options, 'verify'), 'MISSING_ALG_ALLOWLIST');
  }
});

test('unknown `crit` names are refused unless opted in', () => {
  const assertCritVerify = makeCritVerifyAssert(TestError, Code, new Set());
  throwsCode(() => assertCritVerify(['x'], { x: 1 }), 'CRIT_UNSUPPORTED');
  throwsCode(() => assertCritVerify([], {}), 'INVALID_HEADER');
  assertCritVerify(['x'], { x: 1 }, ['x']);
});

test('splitCompact takes exactly three segments', () => {
  const splitCompact = makeSplitCompact(TestError, Code, 'JWT');
  assert.deepEqual(splitCompact('a.b.c'), { encHeader: 'a', encPayload: 'b', encSig: 'c' });
  throwsCode(() => splitCompact('a.b'), 'INVALID_TOKEN');
  throwsCode(() => splitCompact(42), 'INVALID_TOKEN');
});
