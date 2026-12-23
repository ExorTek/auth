import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { detectBot } from '../src/bots.js';
import { parse } from '../src/index.js';
import { buildHintIndex } from '../src/internal/engine.js';

// Each regex with a user agent it matches that does not contain the text an
// earlier keyword extraction picked (from a character class, an optional
// group or an optional last character). The hint must be in every match.
const CASES = [
  [/(baiduspider[-imagevdonwsfcpr]{0,7})\/?([\w.]*)/i, 'Mozilla/5.0 (compatible; Baiduspider/2.0)'],
  [/(brave)(?: chrome)?\/([\d.]+)/i, 'Brave/1.70'],
  [/atari ?vcs/i, 'Mozilla/5.0 (Linux; AtariVCS)'],
  [/\b(sh-?[altvz]?\d\d[a-ekm]?)/i, 'Mozilla/5.0 (Linux; Android 9; SH01) Mobile'],
  [/^((zeki)?tb.*\b) b/i, 'TB782B build/foo'],
  [/\b(ns-?\w{0,9}) b/i, 'Mozilla/5.0 (Linux; Android 9; NS14T004 Build/x)'],
  [/\b(lvtel-)?(v1[12]) b/i, 'Mozilla/5.0 (Linux; Android 9; V11 Build/x)'],
  [/(?!foo)bar(?:baz)?qux/i, 'barqux'],
];

describe('rule keyword hints', () => {
  for (const [regex, ua] of CASES) {
    it(`a hint of ${regex} is text every match contains`, () => {
      assert.match(ua, regex);
      const [hints] = buildHintIndex([[regex], []]);
      for (const hint of hints ?? []) {
        assert.ok(ua.toLowerCase().includes(hint), `hint "${hint}" missing from "${ua}"`);
      }
    });
  }
});

describe('crawlers without a version in the user agent', () => {
  const BOTS = [
    ['Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)', 'Baiduspider', 'search'],
    [
      'Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)',
      'Bytespider',
      'ai-training',
    ],
    ['Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)', 'PetalBot', 'ai-training'],
    ['Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)', 'Yahoo! Slurp', 'search'],
    ['msnbot/2.0b (+http://search.msn.com/msnbot.htm)', 'msnbot', 'search'],
    ['Mozilla/5.0 (compatible; GoogleOther)', 'GoogleOther', undefined],
  ];
  for (const [ua, name, category] of BOTS) {
    it(`detects ${name}`, () => {
      const bot = detectBot(ua);
      assert.equal(bot?.name, name);
      if (category) {
        assert.equal(bot.category, category);
      }
    });
  }

  it('does not take the Petal Search browser for a crawler', () => {
    const ua =
      'Mozilla/5.0 (Linux; Android 10; HMA-L29) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0 Mobile Safari/537.36 PetalBrowser/12.0';
    assert.equal(detectBot(ua), null);
  });

  it('recognises Brave without " chrome" in the user agent', () => {
    assert.equal(
      parse('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Brave/1.70').browser.name,
      'Brave',
    );
  });
});
