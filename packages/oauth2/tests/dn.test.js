import assert from 'node:assert/strict';
import { test } from 'node:test';

import { parseDn, sameDn, subjectAttributes } from '../src/server/security/dn.js';

test('parseDn reads escaped separators as part of the value', () => {
  assert.deepEqual(parseDn('CN=foo\\,O=Bank'), [{ type: 'CN', value: 'foo,O=Bank' }]);
  assert.deepEqual(parseDn('CN=foo,O=Bank'), [
    { type: 'CN', value: 'foo' },
    { type: 'O', value: 'Bank' },
  ]);
  assert.deepEqual(parseDn('cn=a\\2Cb'), [{ type: 'CN', value: 'a,b' }]);
});

test('parseDn refuses malformed and BER-encoded values', () => {
  for (const dn of ['CN', '=x', 'CN=a,', 'CN=a\\', 'CN=#0401']) {
    assert.equal(parseDn(dn), undefined, dn);
  }
});

test('sameDn ignores order, not content or count, and never matches empty', () => {
  const subject = subjectAttributes({ O: 'Bank', CN: 'client' });
  assert.equal(sameDn(subject, parseDn('CN=client,O=Bank')), true);
  assert.equal(sameDn(subject, parseDn('CN=client')), false);
  assert.equal(sameDn(subject, parseDn('CN=client,O=bank')), false);
  assert.equal(sameDn([], []), false);
});

test('subjectAttributes expands multi-valued attributes and refuses non-strings', () => {
  assert.deepEqual(subjectAttributes({ OU: ['a', 'b'] }), [
    { type: 'OU', value: 'a' },
    { type: 'OU', value: 'b' },
  ]);
  assert.equal(subjectAttributes({ CN: 1 }), undefined);
  assert.equal(subjectAttributes(undefined), undefined);
});
