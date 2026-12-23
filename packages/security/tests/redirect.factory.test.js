import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSafeRedirect, safeRedirect, SecurityError, ErrorCode } from '../src/index.js';
import { createSafeRedirect as fromSubpath } from '../src/redirect/index.js';

const INPUTS = [
  '/dashboard',
  '/dashboard?tab=orders&page=2',
  '/a/./b/../c?x=1#frag',
  '//evil.com/pwn',
  '///evil.com',
  '/\\evil.com',
  '\\\\evil.com',
  '/..//evil.com',
  '/a/../..//evil.com',
  '/%2f%2fevil.com',
  '/%5C%5Cevil.com',
  '/x/%5cevil.com',
  '/foo\x00bar',
  '/foo\nbar',
  ' https://app.example.com',
  'javascript:alert(1)',
  'JavaScript:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  'vbscript:x',
  'file:///etc/passwd',
  'blob:https://app.example.com/x',
  'ftp://files.example.com/x',
  'http://app.example.com/x',
  'https://app.example.com/settings',
  'https://APP.Example.COM/x',
  'https://a.b.example.com/x',
  'https://example.com/x',
  'https://evil.com/',
  'https://evil.com@app.example.com/',
  'https://*.example.com/x',
  'https://a_b.example.com/x',
  'https://app.example.com./x',
  'https://[::1]:8443/x',
  'https://bücher.example.com/x',
  'https:%2f%2fevil.com',
  'http://[not-a-host]',
  'dashboard/tab',
  '',
  undefined,
  null,
  42,
];

const OPTION_SETS = [
  undefined,
  {},
  { allowedHosts: ['app.example.com'] },
  { allowedHosts: '*.example.com', defaultTo: '/login' },
  { allowedHosts: ['*.Example.com', '[::1]'], allowedSchemes: ['HTTP', 'https'] },
  { allowedHosts: ['example.com'], allowedSchemes: ['javascript', 'data', 'vbscript', 'file', 'blob', 'https'] },
  { allowRelative: false, allowedHosts: ['app.example.com'] },
];

test('createSafeRedirect: same result as safeRedirect for every input and option set', () => {
  for (const options of OPTION_SETS) {
    const redirect = createSafeRedirect(options);
    for (const input of INPUTS) {
      assert.deepEqual(redirect(input), safeRedirect(input, options), `${JSON.stringify(options)} ${String(input)}`);
    }
  }
});

test('createSafeRedirect: exported from the redirect subpath and the package entry', () => {
  assert.equal(fromSubpath, createSafeRedirect);
});

test('createSafeRedirect: options are validated when the guard is created', () => {
  for (const options of [
    { defaultTo: 'https://elsewhere.com' },
    { defaultTo: '' },
    { defaultTo: 42 },
    { allowedHosts: [123] },
    { allowedHosts: [''] },
  ]) {
    assert.throws(
      () => createSafeRedirect(options),
      err => err instanceof SecurityError && err.code === ErrorCode.INVALID_ARGUMENT,
      JSON.stringify(options),
    );
  }
});

test('createSafeRedirect: options are copied, so later mutation changes nothing', () => {
  const options = { allowedHosts: ['app.example.com'], allowedSchemes: ['https'], allowRelative: false };
  const redirect = createSafeRedirect(options);
  options.allowedHosts.push('evil.com');
  options.allowedSchemes.push('http');
  options.allowRelative = true;
  options.defaultTo = 'https://evil.com';

  assert.deepEqual(redirect('https://evil.com/'), { safe: false, url: '/', reason: 'host' });
  assert.equal(redirect('http://app.example.com/').reason, 'scheme');
  assert.equal(redirect('/x').reason, 'relative-not-allowed');
  // A call with overrides starts from the same snapshot.
  assert.equal(redirect('https://evil.com/', { defaultTo: '/h' }).reason, 'host');
});

test('createSafeRedirect: per-call overrides replace single options for that call only', () => {
  const redirect = createSafeRedirect({ allowedHosts: ['app.example.com'], defaultTo: '/home' });

  assert.equal(redirect('https://pay.example.org/x', { allowedHosts: ['pay.example.org'] }).safe, true);
  assert.equal(redirect('https://app.example.com/x', { allowedHosts: ['pay.example.org'] }).reason, 'host');
  assert.equal(redirect('https://app.example.com/x', { allowedHosts: [] }).reason, 'host');
  assert.equal(redirect('//evil.com', { defaultTo: '/login' }).url, '/login');
  assert.equal(redirect('/x', { allowRelative: false }).url, '/home');

  assert.equal(redirect('https://pay.example.org/x').reason, 'host');
  assert.equal(redirect('//evil.com').url, '/home');
  assert.equal(redirect('/x').safe, true);
});

test('createSafeRedirect: an undefined or null override keeps the factory value', () => {
  const redirect = createSafeRedirect({
    allowedHosts: ['app.example.com'],
    allowedSchemes: ['http'],
    allowRelative: false,
    defaultTo: '/home',
  });
  for (const value of [undefined, null]) {
    const overrides = { allowedHosts: value, allowedSchemes: value, allowRelative: value, defaultTo: value };
    assert.deepEqual(redirect('/x', overrides), { safe: false, url: '/home', reason: 'relative-not-allowed' });
    assert.equal(redirect('http://app.example.com/', overrides).safe, true);
  }
});

test('createSafeRedirect: invalid overrides throw instead of being ignored', () => {
  const redirect = createSafeRedirect();
  assert.throws(() => redirect('/x', { defaultTo: 'https://elsewhere.com' }), SecurityError);
  assert.throws(() => redirect('/x', { allowedHosts: [''] }), SecurityError);
});

// A fallback that leaves the site would turn every rejected input into the
// open redirect the guard exists to stop.
const OFF_SITE_DEFAULTS = [
  '//evil.com',
  '/\\evil.com',
  '/\\/evil.com',
  '/\t/evil.com',
  '/\n/evil.com',
  '/\r/evil.com',
  '/ /evil.com',
  '/..//evil.com',
];

const isInvalidArgument = err => err instanceof SecurityError && err.code === ErrorCode.INVALID_ARGUMENT;

test('redirect guards refuse a defaultTo that can leave the site', () => {
  const redirect = createSafeRedirect();
  for (const defaultTo of OFF_SITE_DEFAULTS) {
    const label = JSON.stringify(defaultTo);
    assert.throws(() => safeRedirect('/x', { defaultTo }), isInvalidArgument, label);
    assert.throws(() => createSafeRedirect({ defaultTo }), isInvalidArgument, label);
    assert.throws(() => redirect('/x', { defaultTo }), isInvalidArgument, label);
  }
});

test('redirect guards keep accepting same-origin defaultTo paths', () => {
  const redirect = createSafeRedirect();
  for (const defaultTo of ['/', '/path', '/a//b', '/login?next=%2Fhome#top']) {
    assert.equal(safeRedirect('', { defaultTo }).url, defaultTo);
    assert.equal(createSafeRedirect({ defaultTo })('').url, defaultTo);
    assert.equal(redirect('', { defaultTo }).url, defaultTo);
  }
});
