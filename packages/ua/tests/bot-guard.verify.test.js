import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { promises as dns } from 'node:dns';

import Fastify from 'fastify';

import { UaError } from '../src/index.js';
import { botGuard } from '../src/middleware/bot-guard-express.js';
import { botGuardPlugin } from '../src/middleware/bot-guard-fastify.js';

const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const BINGBOT = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';
const DUCKDUCKBOT = 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)';
const HOST = 'crawl-66-249-66-1.googlebot.com';

const dnsError = code => Object.assign(new Error(code), { code });

// The PTR name a resolver is asked for (`resolvePtr`), from the address.
function arpa(ip) {
  if (!ip.includes(':')) {
    return `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
  }
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t].map(g => g.padStart(4, '0'));
  return `${groups.join('').split('').reverse().join('.')}.ip6.arpa`;
}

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
  const byArpa = Object.fromEntries(Object.entries(ptr).map(([ip, value]) => [arpa(ip), value]));
  return { calls, resolvePtr: lookup(byArpa, 'ptr'), resolve4: lookup(a, 'a'), resolve6: lookup(aaaa, 'aaaa') };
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
  // The lookup time-out is an unref'd timer, so it never holds a process
  // open. On Node 22 the test runner then sees an empty event loop while a
  // test waits on a hung resolver and cancels the suite; this keeps the loop
  // alive.
  const keepAlive = setInterval(() => {}, 1000);
  after(() => clearInterval(keepAlive));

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
    const hung = { resolvePtr: () => new Promise(() => {}), resolve4: async () => [], resolve6: async () => [] };
    const throwing = {
      ...hung,
      resolvePtr() {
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

  for (const code of ['ESERVFAIL', 'EREFUSED', 'ECONNREFUSED', 'ETIMEOUT']) {
    it(`a resolver failure (${code}) is unverified, not spoofed, and is looked up again after 30 s`, async t => {
      t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
      const resolver = fakeResolver({ ptr: { '66.249.66.1': dnsError(code) } });
      const seen = [];
      const guard = botGuard({ verify: { resolver }, onAllowed: bot => seen.push(bot.verification) });
      assert.equal(await request(guard, '66.249.66.1'), 200);
      assert.deepEqual(seen, ['unverified']);
      t.mock.timers.tick(30_001);
      await request(guard, '66.249.66.1');
      assert.equal(resolver.calls.filter(c => c.startsWith('ptr')).length, 2);
    });
  }

  for (const code of ['ENOTFOUND', 'ENODATA']) {
    it(`a DNS answer without a PTR record (${code}) is spoofed`, async () => {
      let blocked;
      const resolver = fakeResolver({ ptr: { '203.0.113.9': dnsError(code) } });
      const guard = botGuard({ verify: { resolver }, onBlocked: bot => (blocked = bot) });
      assert.equal(await request(guard, '203.0.113.9'), 403);
      assert.equal(blocked.verification, 'spoofed');
    });
  }

  it('with a resolver that only has reverse, a PTR error is never a spoof', async () => {
    const resolver = {
      reverse: async () => {
        throw dnsError('ENOTFOUND');
      },
      resolve4: async () => [],
      resolve6: async () => [],
    };
    const seen = [];
    const guard = botGuard({ verify: { resolver }, onAllowed: bot => seen.push(bot.verification) });
    assert.equal(await request(guard, '203.0.113.9'), 200);
    assert.deepEqual(seen, ['unverified']);
    const hosts = { reverse: async () => [HOST], resolve4: async () => ['66.249.66.1'], resolve6: async () => [] };
    assert.equal(await request(botGuard({ verify: { resolver: hosts } }), '66.249.66.1'), 200);
  });

  it('keeps a spoofed verdict for 5 minutes, not the whole cacheTtl', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    const resolver = fakeResolver();
    const guard = botGuard({ verify: { resolver } });
    assert.equal(await request(guard, '203.0.113.9'), 403);
    t.mock.timers.tick(4 * 60_000);
    await request(guard, '203.0.113.9');
    assert.equal(resolver.calls.filter(c => c.startsWith('ptr')).length, 1);
    t.mock.timers.tick(60_001);
    await request(guard, '203.0.113.9');
    assert.equal(resolver.calls.filter(c => c.startsWith('ptr')).length, 2);
  });

  it('caps lookups in flight, and a negative verdict covers the IPv6 /64', async () => {
    let inFlight = 0;
    let peak = 0;
    let calls = 0;
    const resolver = {
      resolvePtr: () => {
        calls++;
        peak = Math.max(peak, ++inFlight);
        return new Promise(resolve => setTimeout(resolve, 20)).then(() => {
          inFlight--;
          throw dnsError('ENOTFOUND');
        });
      },
      resolve4: async () => [],
      resolve6: async () => [],
    };
    const guard = botGuard({ verify: { resolver, timeout: 1000 } });
    const ips = Array.from({ length: 500 }, (_, i) => `2001:db8:1:2::${(i + 1).toString(16)}`);
    const statuses = await Promise.all(ips.map(ip => request(guard, ip)));
    assert.ok(peak <= 50, `peak ${peak}`);
    assert.equal(calls, 50);
    assert.equal(statuses.filter(s => s === 403).length, 50);
    // The /64 now has a spoofed verdict: a new address in it is not looked up.
    assert.equal(await request(guard, '2001:db8:1:2::ffff'), 403);
    assert.equal(calls, 50);
    // Another /64 is.
    await request(guard, '2001:db8:1:3::1');
    assert.equal(calls, 51);
  });

  it('builds one default resolver and does not cancel it on a time-out', async t => {
    let built = 0;
    let cancelled = 0;
    class HungResolver {
      constructor() {
        built++;
      }
      resolvePtr() {
        return new Promise(() => {});
      }
      cancel() {
        cancelled++;
      }
    }
    t.mock.method(dns, 'Resolver', HungResolver);
    const guard = botGuard({ verify: { timeout: 10 } });
    for (const ip of ['66.249.66.1', '66.249.66.2', '66.249.66.3']) {
      assert.equal(await request(guard, ip), 200);
    }
    assert.equal(built, 1);
    assert.equal(cancelled, 0);
  });

  it('rejects malformed options', () => {
    for (const verify of [
      'yes',
      { onError: 'deny' },
      { timeout: 0 },
      { cacheMax: -1 },
      { getIp: 'x' },
      { maxLookups: 0 },
      { resolver: { resolve4() {}, resolve6() {} } },
    ]) {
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

describe('botGuard — verify Google ad crawlers by their full names', () => {
  const ADSBOT = 'AdsBot-Google (+http://www.google.com/adsbot.html)';
  const ADS_HOST = 'google-proxy-66-249-81-1.google.com';
  const keepAlive = setInterval(() => {}, 1000);
  after(() => clearInterval(keepAlive));

  it('checks AdsBot-Google against google.com', async () => {
    const seen = [];
    const resolver = fakeResolver({ ptr: { '66.249.81.1': [ADS_HOST] }, a: { [ADS_HOST]: ['66.249.81.1'] } });
    const guard = botGuard({ verify: { resolver }, onAllowed: bot => seen.push([bot.name, bot.verification]) });
    assert.equal(await request(guard, '66.249.81.1', ADSBOT), 200);
    assert.deepEqual(seen, [['AdsBot-Google', 'verified']]);
  });

  it('does not accept a googlebot.com host for AdsBot-Google', async () => {
    const seen = [];
    const guard = botGuard({
      verify: { resolver: google() },
      onAllowed: bot => seen.push(bot.verification),
      onBlocked: bot => seen.push(bot.verification),
    });
    await request(guard, '66.249.66.1', ADSBOT);
    assert.deepEqual(seen, ['spoofed']);
  });
});
