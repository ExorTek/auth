import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';

import { UaError } from '../src/index.js';
import { botGuard } from '../src/middleware/bot-guard-express.js';
import { botGuardPlugin } from '../src/middleware/bot-guard-fastify.js';

const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const BINGBOT = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';
const DUCKDUCKBOT = 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)';
const HOST = 'crawl-66-249-66-1.googlebot.com';

const dnsError = code => Object.assign(new Error(code), { code });

function fakeResolver({ ptr = {}, a = {}, aaaa = {} } = {}) {
  const calls = [];
  const lookup = (table, kind) => async name => {
    calls.push(`${kind} ${name}`);
    const value = table[name] ?? dnsError('ENOTFOUND');
    if (value instanceof Error) {
      throw value;
    }
    return value;
  };
  return { calls, reverse: lookup(ptr, 'ptr'), resolve4: lookup(a, 'a'), resolve6: lookup(aaaa, 'aaaa') };
}

const google = () => fakeResolver({ ptr: { '66.249.66.1': [HOST] }, a: { [HOST]: ['66.249.66.1'] } });

function request(guard, ip, ua = GOOGLEBOT) {
  return new Promise((resolve, reject) => {
    let status = 200;
    const res = {
      writeHead(code) {
        status = code;
      },
      end() {
        resolve(status);
      },
    };
    guard({ headers: { 'user-agent': ua }, ip }, res, err => (err ? reject(err) : resolve(status)));
  });
}

describe('botGuard — verify (forward-confirmed reverse DNS)', () => {
  it('lets a confirmed crawler through, also from a mapped address', async () => {
    const seen = [];
    const guard = botGuard({ verify: { resolver: google() }, onAllowed: bot => seen.push(bot.verification) });
    assert.equal(await request(guard, '66.249.66.1'), 200);
    assert.equal(await request(guard, '::ffff:66.249.66.1'), 200);
    assert.deepEqual(seen, ['verified', 'verified']);
  });

  it('confirms an IPv6 crawler whatever form the addresses are written in', async () => {
    const resolver = fakeResolver({
      ptr: { '2001:4860:4801::1': [HOST] },
      aaaa: { [HOST]: ['2001:4860:4801:0:0:0:0:1'] },
    });
    assert.equal(await request(botGuard({ verify: { resolver } }), '2001:4860:4801::1'), 200);
  });

  const spoofs = [
    ['no PTR record', fakeResolver()],
    ['a PTR outside the vendor domains', fakeResolver({ ptr: { '203.0.113.9': ['evilgooglebot.com'] } })],
    [
      'a PTR the forward lookup does not confirm',
      fakeResolver({ ptr: { '203.0.113.9': [HOST] }, a: { [HOST]: ['66.249.66.1'] } }),
    ],
  ];
  for (const [name, resolver] of spoofs) {
    it(`blocks ${name}, even for an allowed category`, async () => {
      let blocked;
      const guard = botGuard({ allow: ['search'], verify: { resolver }, onBlocked: bot => (blocked = bot) });
      assert.equal(await request(guard, '203.0.113.9'), 403);
      assert.equal(blocked.verification, 'spoofed');
    });
  }

  it('checks each vendor against its own domains', async () => {
    const resolver = google();
    assert.equal(await request(botGuard({ verify: { resolver } }), '66.249.66.1', BINGBOT), 403);
  });

  it('leaves bots without a published domain alone and looks nothing up', async () => {
    const resolver = google();
    assert.equal(await request(botGuard({ verify: { resolver } }), '203.0.113.9', DUCKDUCKBOT), 200);
    assert.deepEqual(resolver.calls, []);
  });

  it('does not look up a bot the category rules already block', async () => {
    const resolver = google();
    assert.equal(await request(botGuard({ deny: ['search'], verify: { resolver } }), '66.249.66.1'), 403);
    assert.deepEqual(resolver.calls, []);
  });

  it('a failed or slow lookup is unverified: allowed by default, blocked with onError: block', async () => {
    const servfail = fakeResolver({ ptr: { '203.0.113.9': dnsError('ESERVFAIL') } });
    const hung = { reverse: () => new Promise(() => {}), resolve4: async () => [], resolve6: async () => [] };
    const throwing = {
      ...hung,
      reverse() {
        throw new Error('boom');
      },
    };
    for (const resolver of [servfail, hung, throwing]) {
      const open = botGuard({ verify: { resolver, timeout: 20 } });
      const closed = botGuard({ verify: { resolver, timeout: 20, onError: 'block' } });
      assert.equal(await request(open, '203.0.113.9'), 200);
      assert.equal(await request(closed, '203.0.113.9'), 403);
    }
  });

  // A private address means the proxy setup hides the client: calling it a
  // spoof would block every real crawler.
  it('never calls a private or missing address spoofed', async () => {
    const resolver = fakeResolver();
    const guard = botGuard({ verify: { resolver } });
    for (const ip of ['127.0.0.1', '10.0.0.5', '::1', 'fd00::1', 'not-an-ip', undefined]) {
      assert.equal(await request(guard, ip), 200, String(ip));
    }
    assert.deepEqual(resolver.calls, []);
  });

  it('caches one verdict per address, shared by concurrent requests', async () => {
    const resolver = google();
    const guard = botGuard({ verify: { resolver } });
    await Promise.all([request(guard, '66.249.66.1'), request(guard, '66.249.66.1')]);
    await request(guard, '66.249.66.1');
    assert.equal(resolver.calls.filter(c => c.startsWith('ptr')).length, 1);
  });

  it('keeps the cache bounded', async () => {
    const resolver = fakeResolver();
    const guard = botGuard({ verify: { resolver, cacheMax: 1 } });
    for (const ip of ['203.0.113.1', '203.0.113.2', '203.0.113.1']) {
      await request(guard, ip);
    }
    assert.equal(resolver.calls.length, 3);
  });

  it('reads the address from verify.getIp when given', async () => {
    const guard = botGuard({ verify: { resolver: google(), getIp: () => '66.249.66.1' } });
    assert.equal(await request(guard, '203.0.113.9'), 200);
  });

  it('rejects malformed options', () => {
    for (const verify of ['yes', { onError: 'deny' }, { timeout: 0 }, { cacheMax: -1 }, { getIp: 'x' }]) {
      assert.throws(() => botGuard({ verify }), UaError, JSON.stringify(verify));
    }
  });

  it('fastify: blocks a spoofed crawler and lets a confirmed one through', async () => {
    const app = Fastify({ logger: false, trustProxy: true });
    await app.register(botGuardPlugin, { verify: { resolver: google() } });
    app.get('/', async () => 'ok');
    const hit = ip => app.inject({ url: '/', headers: { 'user-agent': GOOGLEBOT, 'x-forwarded-for': ip } });
    assert.equal((await hit('66.249.66.1')).statusCode, 200);
    assert.equal((await hit('203.0.113.9')).statusCode, 403);
    await app.close();
  });
});
