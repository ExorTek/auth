import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { uaMiddleware } from '../src/middleware/express.js';
import { uaPlugin } from '../src/middleware/fastify.js';
import { botGuardPlugin } from '../src/middleware/bot-guard-fastify.js';

const PLUGIN_META = Symbol.for('plugin-meta');

describe('adapter symmetry', () => {
  it('both Fastify plugins declare a fastify range', () => {
    assert.equal(uaPlugin[PLUGIN_META].fastify, '^4.28.0 || ^5.0.0');
    assert.equal(botGuardPlugin[PLUGIN_META].fastify, '^4.28.0 || ^5.0.0');
  });

  it('attach names the request property; property stays an alias', () => {
    for (const options of [{ attach: 'agent' }, { property: 'agent' }, { attach: 'agent', property: 'other' }]) {
      const req = { headers: { 'user-agent': 'Mozilla/5.0 Chrome/120' } };
      uaMiddleware({ ...options, sendAcceptCH: false })(req, {}, () => {});
      assert.ok(req.agent, JSON.stringify(options));
    }
  });

  it('the Express bot guard is also exported as ./middleware/bot-guard/express', async () => {
    const named = await import('@exortek/ua/middleware/bot-guard/express');
    const alias = await import('@exortek/ua/middleware/bot-guard');
    assert.equal(named.botGuard, alias.botGuard);
  });

  it('the adapters are also exported as ./express and ./fastify, like apikey', async () => {
    const express = await import('@exortek/ua/express');
    const fastify = await import('@exortek/ua/fastify');
    assert.equal(express.uaMiddleware, (await import('@exortek/ua/middleware/express')).uaMiddleware);
    assert.equal(fastify.uaPlugin, (await import('@exortek/ua/middleware/fastify')).uaPlugin);
  });
});
