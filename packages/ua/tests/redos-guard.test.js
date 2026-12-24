import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { parse, clearCache } from '../src/index.js';
import { UA_MAX_LENGTH } from '../src/internal/constants.js';
import { detectBot } from '../src/bots.js';

// Some rule regexes are polynomial (recheck flags the Samsung TV, `droid.+aft`,
// `droid .+?; ... safari` and `mozilla/... rv:... gecko` tables). They are
// harmless only because the input is capped, so the cap is part of the contract
// and is what these tests assert: what the rules see, not how long they take.

// Rule sections are lazy getters; a bare parse() runs no rule at all.
function readAll({ ua, browser, os, device, engine, cpu }) {
  return { ua, browser, os, device, engine, cpu };
}

/** Longest string any `RegExp#exec` received while `fn` ran. */
function longestExecInput(fn) {
  const original = RegExp.prototype.exec;
  let longest = 0;
  RegExp.prototype.exec = function (input) {
    longest = Math.max(longest, String(input).length);
    return original.call(this, input);
  };
  try {
    fn();
  } finally {
    RegExp.prototype.exec = original;
  }
  return longest;
}

const hostile = {
  'droid .+?; … safari': `Mozilla/5.0 (Linux; Android 10; ${'droid ;'.repeat(100)} safari`,
  'droid.+aft': `Mozilla/5.0 droid${'a'.repeat(480)}`,
  'mozilla … rv: … gecko': `Mozilla/5.0 rv:${' '.repeat(470)}gecko`,
  'samsung smart-tv': `SMART-TV; ${'Samsung '.repeat(60)}`,
  'enormous rv: … gecko': `Mozilla/5.0 rv:${' '.repeat(300_000)}gecko`,
};

describe('ua input cap keeps polynomial rules cheap', () => {
  beforeEach(() => clearCache());

  it('UA_MAX_LENGTH stays at or below 500', () => {
    assert.ok(UA_MAX_LENGTH <= 500, `UA_MAX_LENGTH is ${UA_MAX_LENGTH}`);
  });

  for (const [name, base] of Object.entries(hostile)) {
    // Guarantees every entry overflows the cap, with a tail the rules would match.
    const ua = `${base.padEnd(UA_MAX_LENGTH, 'x')} Windows NT 10.0; Win64; x64 Firefox/99.0`;

    it(`no rule regex sees more than the cap: ${name}`, () => {
      const result = parse(ua);
      const longest = longestExecInput(() => readAll(result));
      assert.equal(longest, UA_MAX_LENGTH);
    });

    it(`no bot rule regex sees more than the cap: ${name}`, () => {
      // A suffix per case keeps the bot cache from answering without a run.
      const longest = longestExecInput(() => detectBot(`${ua} ${name}`));
      assert.ok(longest > 0, 'the bot rules ran');
      assert.ok(longest <= UA_MAX_LENGTH, `longest exec input ${longest}`);
    });

    it(`parses the same as its capped prefix: ${name}`, () => {
      const full = readAll(parse(ua));
      clearCache();
      assert.deepEqual(full, readAll(parse(ua.slice(0, UA_MAX_LENGTH))));
    });
  }

  // Coarse backstop for a rule that is catastrophic even on capped input. The
  // fastest of three runs filters out GC pauses and a loaded CI runner; a full
  // parse takes a few milliseconds, so the budget leaves two orders of magnitude.
  for (const [name, ua] of Object.entries(hostile)) {
    it(`a full parse of capped input is not catastrophic: ${name}`, () => {
      const runs = [1, 2, 3].map(() => {
        clearCache();
        const start = performance.now();
        readAll(parse(ua));
        return performance.now() - start;
      });
      assert.ok(Math.min(...runs) < 1000, `fastest run: ${Math.min(...runs)} ms`);
    });
  }
});

describe('ua client-hint values are capped', () => {
  const UA = 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120';
  const long = 'a'.repeat(UA_MAX_LENGTH * 4);
  const capped = 'a'.repeat(UA_MAX_LENGTH);
  const withHeaders = headers => parse(UA, { headers });

  beforeEach(() => clearCache());

  it('single-value hints are cut to the cap', () => {
    const result = withHeaders({
      'sec-ch-ua-model': `"${long}"`,
      'sec-ch-ua-platform': `"${long}"`,
      'sec-ch-ua-platform-version': `"${long}"`,
      'sec-ch-ua-arch': `"${long}"`,
    });
    assert.equal(result.device.model, capped);
    assert.equal(result.os.name, capped);
    assert.equal(result.os.version, capped);
    assert.equal(result.cpu.architecture, capped);
  });

  for (const header of ['sec-ch-ua', 'sec-ch-ua-full-version-list']) {
    it(`brands past the cap are ignored: ${header}`, () => {
      // A brand following `Chromium` would override it if it were read.
      const early = '"Chromium";v="1", ';
      const value = `${early.padEnd(UA_MAX_LENGTH, ' ')}"Late";v="2"`;
      assert.equal(withHeaders({ [header]: value }).browser.name, 'Chromium');
    });
  }

  it('the cache key keeps apart values whose parsed results differ past the cap', () => {
    // Quotes are removed before the cap applies, so the characters that end
    // up in the result can lie past the raw cap.
    const quoted = `"${'x'.repeat(UA_MAX_LENGTH - 1)}`;
    const first = withHeaders({ 'sec-ch-ua-model': `${quoted}AAA` });
    const second = withHeaders({ 'sec-ch-ua-model': `${quoted}BBB` });
    assert.notEqual(first.device.model, second.device.model);
  });
});

describe('linear-time regex fixes keep expected matches and finish fast on long adversarial inputs', () => {
  beforeEach(() => clearCache());

  it('pins expected parse and detectBot results for tightened rules', () => {
    // bots.js: algolia crawler & yandexbot mirrordetector
    const algolia1 = detectBot('Algolia Crawler/1.0');
    assert.ok(algolia1);
    assert.equal(algolia1.name, 'Algolia Crawler');
    assert.equal(algolia1.version, '1.0');

    const algolia2 = detectBot('Algolia Crawler Extra/2.1');
    assert.ok(algolia2);
    assert.equal(algolia2.name, 'Algolia Crawler Extra');

    const yandex = detectBot('Mozilla/5.0 (compatible; YandexBot/3.0; MirrorDetector; +http://yandex.com/bots)');
    assert.ok(yandex);
    assert.equal(yandex.name, 'YandexBot');
    assert.equal('YandexBot/3.0; MirrorDetector'.replace(/\/[\w.]+;/gi, ''), 'YandexBot MirrorDetector');

    // browser.js: electron/ios in-app, VS Code, MPlayer svn, Mozilla fallback
    const slack = parse(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Slack/4.35.126 Chrome/118.0.0.0 Electron/27.0.0 Safari/537.36',
    );
    assert.equal(slack.browser.name, 'Slack');
    assert.equal(slack.browser.version, '4.35.126');

    const vscode = parse(
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Code/1.85.1 Chrome/114.0.0.0 Electron/25.9.7 Safari/537.36',
    );
    assert.equal(vscode.browser.name, 'VS Code');
    assert.equal(vscode.browser.version, '1.85.1');

    const mplayer = parse('MPlayer svn-r38192-9.2.0');
    assert.equal(mplayer.browser.name, 'MPlayer');
    assert.equal(mplayer.browser.version, 'r38192-9.2.0');

    const moz = parse('Mozilla/4.0 (X11; Linux)');
    assert.equal(moz.browser.name, 'Mozilla');
    assert.equal(moz.browser.version, '4.0');

    const ie = parse('Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)');
    assert.equal(ie.browser.name, 'IE');

    // devices/mobile.js: Redmi and LG
    const redmi = parse('Mozilla/5.0 (Linux; Android 13; Redmi Note 12 Build/TKQ1) AppleWebKit/537.36');
    assert.equal(redmi.device.vendor, 'Xiaomi');
    assert.equal(redmi.device.model, 'Redmi Note 12');

    const lg = parse('Mozilla/5.0 (Linux; Android 5.0; LG-D855 Build/LRX21R) AppleWebKit/537.36');
    assert.equal(lg.device.vendor, 'LG');
    assert.equal(lg.device.model, 'D855');

    const lgBrowser = parse('Mozilla/5.0 (Web0S; Linux/SmartTV) LG Browser/8.0');
    assert.notEqual(lgBrowser.device.type, 'mobile');

    // devices/xr.js: Quest 3S / Quest 2 / Quest Pro
    const quest3s = parse('Mozilla/5.0 (X11; Linux x86_64; Quest 3S) AppleWebKit/537.36 VR Safari/537.36');
    assert.equal(quest3s.device.model, 'Quest 3S');
    assert.equal(quest3s.device.type, 'xr');

    const quest2 = parse('Mozilla/5.0 (X11; Linux x86_64; Quest 2) AppleWebKit/537.36 VR Safari/537.36');
    assert.equal(quest2.device.model, 'Quest 2');

    const questPro = parse('Mozilla/5.0 (X11; Linux x86_64; Quest Pro) AppleWebKit/537.36 VR Safari/537.36');
    assert.equal(questPro.device.model, 'Quest Pro');
  });

  it('tightened regexes finish in < 50 ms even on 50k-char adversarial inputs without capping', async () => {
    const [{ browserRules }, { mobileRules }, { xrRules }, { crawlerRules }] = await Promise.all([
      import('../src/internal/regexes/browser.js'),
      import('../src/internal/regexes/devices/mobile.js'),
      import('../src/internal/regexes/devices/xr.js'),
      import('../src/internal/regexes/bots.js'),
    ]);
    const findRule = (rules, needle) => {
      for (let i = 0; i < rules.length; i += 2) {
        for (const r of rules[i]) {
          if (r instanceof RegExp && r.source.includes(needle)) {
            return r;
          }
        }
      }
      throw new Error(`Rule not found: ${needle}`);
    };

    const cases = [
      [findRule(browserRules, 'rocket\\.chat'), `Slack/${'1'.repeat(50_000)}`],
      [findRule(browserRules, 'code\\/'), `) Code/${'1'.repeat(50_000)}`],
      [findRule(browserRules, 'sherpya-'), `MPlayer svn-r1-${'1'.repeat(50_000)}!`],
      [findRule(browserRules, 'compatible'), `Mozilla/4.${'0'.repeat(50_000)} compatible`],
      [findRule(mobileRules, 'redmi'), `Android; Redmi ${'a'.repeat(50_000)}!`],
      [findRule(mobileRules, 'webos'), `lg${' '.repeat(50_000)}browser`],
      [findRule(xrRules, 'quest'), `Quest 3S${' '.repeat(50_000)}`],
      [findRule(crawlerRules, 'algolia crawler'), `Algolia Crawler ${'a'.repeat(50_000)}`],
      [/\/[\w.]+;/gi, `${'/'.repeat(50_000)}!`],
    ];

    for (const [re, input] of cases) {
      const start = performance.now();
      re.test(input);
      const elapsed = performance.now() - start;
      assert.ok(elapsed < 50, `${re} took ${elapsed.toFixed(1)} ms`);
    }
  });
});
