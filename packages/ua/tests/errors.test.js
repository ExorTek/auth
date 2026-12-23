import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { ErrorCode, UaError, parse, satisfies } from '../src/index.js';
import { BOT_CATEGORY, createBotDetector } from '../src/bots.js';
import { createFingerprint, fingerprintRequest } from '../src/fingerprint.js';
import { uaMiddleware } from '../src/middleware/express.js';
import { uaPlugin } from '../src/middleware/fastify.js';
import { botGuard } from '../src/middleware/bot-guard-express.js';
import { botGuardPlugin } from '../src/middleware/bot-guard-fastify.js';

const CHROME =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

const invalid = field => err => {
  assert.ok(err instanceof UaError, `expected UaError, got ${err?.constructor?.name}: ${err?.message}`);
  assert.equal(err.code, ErrorCode.INVALID_ARGUMENT);
  assert.equal(err.status, 400);
  assert.ok(err.message.includes(field), `'${err.message}' does not name ${field}`);
  return true;
};

/** Each case is `[bad value, field the message must name]`. */
function rejects(run, cases) {
  for (const [value, field] of cases) {
    assert.throws(() => run(value), invalid(field), field);
  }
}

describe('ErrorCode', () => {
  test('is frozen', () => {
    assert.ok(Object.isFrozen(ErrorCode));
  });
});

describe('parse()', () => {
  test('rejects wrongly shaped options', () => {
    rejects(
      options => parse(CHROME, options),
      [
        [null, 'parse.options'],
        ['headers', 'parse.options'],
        [{ headers: 'sec-ch-ua' }, 'parse.options.headers'],
        [{ headers: [] }, 'parse.options.headers'],
        [{ clientHints: 'false' }, 'parse.options.clientHints'],
      ],
    );
  });

  test('stays lenient about the User-Agent itself', () => {
    for (const ua of [undefined, null, '', 42]) {
      assert.equal(parse(ua).ua, '');
    }
    assert.equal(parse(CHROME, {}).browser.name, 'Chrome');
  });
});

describe('satisfies()', () => {
  test('rejects a wrongly shaped result or conditions', () => {
    rejects(result => satisfies(result, {}), [[null, 'satisfies.result']]);
    rejects(
      conditions => satisfies(parse(CHROME), conditions),
      [
        [undefined, 'satisfies.conditions'],
        ['>=120', 'satisfies.conditions'],
        [{ chrome: 120 }, 'satisfies.conditions.chrome'],
        [{ mobile: { safari: 16 } }, 'satisfies.conditions.mobile.safari'],
      ],
    );
  });

  test('keeps returning false for a result without a browser', () => {
    assert.equal(satisfies(parse(''), { chrome: '>=1' }), false);
  });
});

describe('createBotDetector()', () => {
  test('rejects wrongly shaped patterns when the detector is created', () => {
    rejects(createBotDetector, [
      [undefined, 'createBotDetector.extraPatterns'],
      [{ pattern: /x/, name: 'X' }, 'createBotDetector.extraPatterns'],
      [[null], 'createBotDetector.extraPatterns[0]'],
      [[{ pattern: 'mybot', name: 'X' }], 'createBotDetector.extraPatterns[0].pattern'],
      [[{ pattern: /x/ }], 'createBotDetector.extraPatterns[0].name'],
      [[{ pattern: /x/, name: 'X', category: 1 }], 'createBotDetector.extraPatterns[0].category'],
    ]);
  });
});

describe('createFingerprint()', () => {
  test('rejects a wrongly shaped input or options', () => {
    rejects(createFingerprint, [
      [undefined, 'createFingerprint.input'],
      [CHROME, 'createFingerprint.input'],
      [{ headers: 'x' }, 'createFingerprint.input.headers'],
    ]);
    rejects(
      options => createFingerprint({ ua: CHROME }, options),
      [
        [null, 'createFingerprint.options'],
        [{ includeIP: 'yes' }, 'createFingerprint.options.includeIP'],
        [{ subnet: 1 }, 'createFingerprint.options.subnet'],
        [{ strict: 'false' }, 'createFingerprint.options.strict'],
        [{ algorithm: '' }, 'createFingerprint.options.algorithm'],
        [{ algorithm: 'no-such-hash' }, 'createFingerprint.options.algorithm'],
      ],
    );
  });

  test('keeps the cause of an unsupported algorithm', () => {
    assert.throws(
      () => createFingerprint({}, { algorithm: 'no-such-hash' }),
      err => err.cause instanceof Error,
    );
  });

  test('fingerprintRequest rejects a missing request', () => {
    rejects(fingerprintRequest, [[undefined, 'fingerprintRequest.req']]);
  });

  test('stays lenient about the request signals', () => {
    assert.match(createFingerprint({}), /^fp_[0-9a-f]{32}$/);
    assert.match(createFingerprint({ ua: 42, ip: undefined }), /^fp_/);
    assert.match(fingerprintRequest({}), /^fp_/);
  });
});

describe('uaMiddleware() / uaPlugin', () => {
  const cases = [
    ['ua', 'uaMiddleware.options'],
    [null, 'uaMiddleware.options'],
    [{ clientHints: 'no' }, 'uaMiddleware.options.clientHints'],
    [{ sendAcceptCH: 0 }, 'uaMiddleware.options.sendAcceptCH'],
    [{ detectBots: 'yes' }, 'uaMiddleware.options.detectBots'],
    [{ attach: '' }, 'uaMiddleware.options.attach'],
    [{ property: 1 }, 'uaMiddleware.options.property'],
    [{ hints: 'sec-ch-ua' }, 'uaMiddleware.options.hints'],
    [{ onUnknown: 'log' }, 'uaMiddleware.options.onUnknown'],
    [{ onBot: true }, 'uaMiddleware.options.onBot'],
    [{ onParsed: {} }, 'uaMiddleware.options.onParsed'],
  ];

  test('Express adapter throws at setup', () => {
    rejects(uaMiddleware, cases);
    assert.equal(typeof uaMiddleware(), 'function');
  });

  test('Fastify adapter rejects at registration', async () => {
    for (const [options, field] of cases.slice(2)) {
      await assert.rejects(uaPlugin({}, options), invalid(field), field);
    }
  });
});

describe('botGuard() / botGuardPlugin', () => {
  const cases = [
    ['deny', 'botGuard.options'],
    [null, 'botGuard.options'],
    // A string is iterable: it used to become a set of characters and block nothing.
    [{ deny: 'ai-training' }, 'botGuard.options.deny'],
    [{ allow: 'search' }, 'botGuard.options.allow'],
    [{ deny: [1] }, 'botGuard.options.deny'],
    // `cli` and `library` are values of bot.type, not categories: curl is category `generic`.
    [{ deny: ['cli'] }, 'botGuard.options.deny'],
    [{ deny: ['ai-training', 'library'] }, 'botGuard.options.deny'],
    [{ allow: ['serach'] }, 'botGuard.options.allow'],
    [{ denyAll: 'false' }, 'botGuard.options.denyAll'],
    [{ status: '403' }, 'botGuard.options.status'],
    [{ status: 99 }, 'botGuard.options.status'],
    [{ status: 600 }, 'botGuard.options.status'],
    [{ onBlocked: 'log' }, 'botGuard.options.onBlocked'],
    [{ onAllowed: 1 }, 'botGuard.options.onAllowed'],
    [{ verify: 'yes' }, 'botGuard.options.verify'],
    [{ verify: { onError: 'deny' } }, 'botGuard.options.verify.onError'],
    [{ verify: { timeout: 0 } }, 'botGuard.options.verify.timeout'],
    [{ verify: { getIp: 'ip' } }, 'botGuard.options.verify.getIp'],
    [{ verify: { resolver: {} } }, 'botGuard.options.verify.resolver'],
  ];

  test('Express adapter throws at setup', () => {
    rejects(botGuard, cases);
  });

  test('Fastify adapter rejects at registration', async () => {
    for (const [options, field] of cases.slice(2)) {
      await assert.rejects(botGuardPlugin({}, options), invalid(field), field);
    }
  });

  test('accepts valid options, including a Set of categories', () => {
    assert.equal(typeof botGuard({ deny: new Set(['seo']), allow: [], verify: false }), 'function');
  });

  test('accepts every BOT_CATEGORY value and names the known ones when refusing', () => {
    assert.equal(typeof botGuard({ deny: Object.values(BOT_CATEGORY) }), 'function');
    assert.throws(
      () => botGuard({ deny: ['cli'] }),
      err => err.code === ErrorCode.INVALID_ARGUMENT && /"cli"/.test(err.message) && /generic/.test(err.message),
    );
  });

  test('an undefined status falls back to 403', () => {
    let sent;
    const res = { writeHead: status => (sent = status), end() {} };
    botGuard({ denyAll: true, status: undefined })({ headers: { 'user-agent': 'curl/8.0' } }, res, () => {});
    assert.equal(sent, 403);
  });
});

describe('option checks that keep a bad value out of every response', () => {
  test('uaMiddleware: hints must be header names', () => {
    rejects(
      hints => uaMiddleware({ hints }),
      [
        [['sec-ch-ua\r\nx: 1'], 'hints'],
        [['not a token'], 'hints'],
        [[''], 'hints'],
      ],
    );
    assert.doesNotThrow(() => uaMiddleware({ hints: ['sec-ch-ua-model', 'Sec-CH-UA-Arch'] }));
  });

  test('uaMiddleware: attach and property cannot name a prototype member', () => {
    for (const name of ['__proto__', 'constructor', 'prototype']) {
      assert.throws(() => uaMiddleware({ attach: name }), invalid('attach'));
      assert.throws(() => uaMiddleware({ property: name }), invalid('property'));
    }
  });

  test('createFingerprint: request signals of the wrong type count as absent instead of throwing', () => {
    const plain = createFingerprint({ ua: CHROME }, { includeIP: true });
    assert.equal(createFingerprint({ ua: CHROME, ip: 12345 }, { includeIP: true }), plain);
    assert.equal(
      createFingerprint({ ua: CHROME, headers: { 'accept-language': 5 } }),
      createFingerprint({ ua: CHROME }),
    );
    assert.equal(
      createFingerprint({ ua: CHROME, headers: { 'accept-language': ['en-US,en;q=0.9', 'de'] } }),
      createFingerprint({ ua: CHROME, headers: { 'accept-language': 'en-US,en;q=0.9' } }),
    );
  });
});
