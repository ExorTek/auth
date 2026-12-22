import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';

import { UaError } from '../src/index.js';
import { uaMiddleware } from '../src/middleware/express.js';
import { uaPlugin } from '../src/middleware/fastify.js';

const LOW = 'sec-ch-ua, sec-ch-ua-mobile, sec-ch-ua-platform';
const UA =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36';

function run(options, headers = {}) {
  const req = { headers: { 'user-agent': UA, ...headers } };
  const res = {
    headers: {},
    setHeader(k, v) {
      this.headers[k] = v;
    },
    appendHeader(k, v) {
      this.headers[k] = v;
    },
  };
  uaMiddleware(options)(req, res, () => {});
  return { req, res };
}

describe('uaMiddleware — hints option', () => {
  it('asks for and varies on low-entropy hints only by default', () => {
    const { res } = run();
    assert.equal(res.headers['Accept-CH'], LOW);
    assert.equal(res.headers.Vary, LOW);
  });

  // A hint the response does not vary on must not change the response, or a
  // shared cache serves one client's variant to another.
  it('ignores a hint that is not listed in Vary', () => {
    const { req } = run(undefined, { 'sec-ch-ua-model': '"Pixel 8"', 'sec-ch-ua-platform': '"Android"' });
    assert.notEqual(req.ua.device.model, 'Pixel 8');
    assert.equal(req.ua.os.name, 'Android');
  });

  it('parses and varies on the listed hints', () => {
    const { req, res } = run({ hints: ['Sec-CH-UA-Model'] }, { 'sec-ch-ua-model': '"Pixel 8"' });
    assert.equal(res.headers.Vary, 'sec-ch-ua-model');
    assert.equal(req.ua.device.model, 'Pixel 8');
  });

  it("'all' restores every hint", () => {
    const { req, res } = run({ hints: 'all' }, { 'sec-ch-ua-model': '"Pixel 8"' });
    assert.match(res.headers.Vary, /sec-ch-ua-full-version-list/);
    assert.equal(req.ua.device.model, 'Pixel 8');
  });

  it('parses every sent hint when the app owns Accept-CH and Vary', () => {
    const { req, res } = run({ sendAcceptCH: false }, { 'sec-ch-ua-model': '"Pixel 8"' });
    assert.equal(res.headers.Vary, undefined);
    assert.equal(req.ua.device.model, 'Pixel 8');
  });

  it('rejects a malformed hints option', () => {
    for (const hints of ['high', 1, [1], null]) {
      assert.throws(() => uaMiddleware({ hints }), UaError);
    }
  });

  it('fastify: sends and applies the same set', async () => {
    const app = Fastify({ logger: false });
    await app.register(uaPlugin);
    app.get('/', async request => ({ model: request.ua.device.model ?? null }));
    const res = await app.inject({ url: '/', headers: { 'user-agent': UA, 'sec-ch-ua-model': '"Pixel 8"' } });
    assert.equal(res.headers['accept-ch'], LOW);
    assert.equal(res.headers.vary, LOW);
    assert.notEqual(res.json().model, 'Pixel 8');
    await app.close();
  });
});
