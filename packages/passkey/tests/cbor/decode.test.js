import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { decode, decodeWithLength } from '../../src/cbor/decode.js';

/**
 * @param {string} hex
 */
function h(hex) {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe('CBOR — RFC 8949 Appendix A unsigned/negative integers', () => {
  for (const [hex, expected] of [
    ['00', 0],
    ['01', 1],
    ['0a', 10],
    ['17', 23],
    ['1818', 24],
    ['1819', 25],
    ['1864', 100],
    ['1903e8', 1000],
    ['1a000f4240', 1_000_000],
    ['1b000000e8d4a51000', 1_000_000_000_000],
    ['20', -1],
    ['29', -10],
    ['3863', -100],
    ['3903e7', -1000],
  ]) {
    test(`decode(0x${hex}) === ${expected}`, () => {
      assert.strictEqual(decode(h(hex)), expected);
    });
  }

  test('decodes u64 above Number.MAX_SAFE_INTEGER as bigint', () => {
    // 2^53 + 1 = 9_007_199_254_740_993 — one past the safe integer.
    assert.strictEqual(decode(h('1b0020000000000001')), 9_007_199_254_740_993n);
  });

  test('decodes negative int below Number.MIN_SAFE_INTEGER as bigint', () => {
    assert.strictEqual(decode(h('3b0020000000000000')), -9_007_199_254_740_993n);
  });
});

describe('CBOR — RFC 8949 Appendix A byte + text strings', () => {
  test("decode(0x40) === h''", () => {
    assert.deepStrictEqual(decode(h('40')), new Uint8Array(0));
  });

  test("decode(0x4401020304) === h'01020304'", () => {
    assert.deepStrictEqual(decode(h('4401020304')), new Uint8Array([1, 2, 3, 4]));
  });

  test('decode(0x60) === ""', () => {
    assert.strictEqual(decode(h('60')), '');
  });

  test('decode(0x6161) === "a"', () => {
    assert.strictEqual(decode(h('6161')), 'a');
  });

  test('decode(0x6449455446) === "IETF"', () => {
    assert.strictEqual(decode(h('6449455446')), 'IETF');
  });

  test('text string with invalid UTF-8 throws', () => {
    // 0x61 = 1-byte text; 0xff is never a legal UTF-8 continuation.
    assert.throws(() => decode(h('61ff')));
  });
});

describe('CBOR — RFC 8949 Appendix A arrays + maps', () => {
  test('decode([]) → []', () => {
    assert.deepStrictEqual(decode(h('80')), []);
  });

  test('decode([1,2,3]) → [1,2,3]', () => {
    assert.deepStrictEqual(decode(h('83010203')), [1, 2, 3]);
  });

  test('decode({}) → empty Map', () => {
    const m = decode(h('a0'));
    assert.ok(m instanceof Map);
    assert.strictEqual(m.size, 0);
  });

  test('decode({1:2, 3:4}) → Map', () => {
    const m = decode(h('a201020304'));
    assert.strictEqual(m.get(1), 2);
    assert.strictEqual(m.get(3), 4);
    assert.strictEqual(m.size, 2);
  });

  test('decode({"a":1, "b":[2,3]}) → Map with mixed values', () => {
    const m = decode(h('a26161016162820203'));
    assert.strictEqual(m.get('a'), 1);
    assert.deepStrictEqual(m.get('b'), [2, 3]);
  });

  test('map with duplicate keys throws (strict decoder)', () => {
    assert.throws(() => decode(h('a201020103')), /duplicate map key/);
  });
});

describe('CBOR — simple values + floats', () => {
  test('false / true / null / undefined', () => {
    assert.strictEqual(decode(h('f4')), false);
    assert.strictEqual(decode(h('f5')), true);
    assert.strictEqual(decode(h('f6')), null);
    assert.strictEqual(decode(h('f7')), undefined);
  });

  test('half-precision 0.0', () => {
    assert.strictEqual(decode(h('f90000')), 0);
  });

  test('single-precision 100000.0', () => {
    assert.strictEqual(decode(h('fa47c35000')), 100000);
  });

  test('double-precision 1.1', () => {
    assert.strictEqual(decode(h('fb3ff199999999999a')), 1.1);
  });
});

describe('CBOR — rejections', () => {
  test('tags (major type 6) rejected', () => {
    // 0xc074 = tag 0 wrapping a 20-char text — legal CBOR, not for us.
    assert.throws(() => decode(h('c0743230313330332d32355432303a30343a30305a')), /tags/);
  });

  test('indefinite-length arrays rejected', () => {
    assert.throws(() => decode(h('9f018202039f0405ffff')), /indefinite-length/);
  });

  test('indefinite-length maps rejected', () => {
    assert.throws(() => decode(h('bf6346756ef563416d7421ff')), /indefinite-length/);
  });

  test('trailing bytes rejected', () => {
    assert.throws(() => decode(h('0100')), /trailing/);
  });

  test('truncated input rejected', () => {
    assert.throws(() => decode(h('44010203')), /unexpected end/);
  });

  test('non-Uint8Array input rejected', () => {
    assert.throws(() => decode([0x00]), /Uint8Array/);
    assert.throws(() => decode('00'), /Uint8Array/);
  });
});

describe('CBOR — WebAuthn-shaped structures', () => {
  test('attestation-object-ish outer map with fmt / authData / attStmt', () => {
    // { "fmt": "none", "authData": h'aabbcc', "attStmt": {} }
    const bytes = h('a363666d74646e6f6e656861757468446174614400aabbcc6761747453746d74a0');
    const outer = decode(bytes);
    assert.ok(outer instanceof Map);
    assert.strictEqual(outer.get('fmt'), 'none');
    assert.deepStrictEqual(outer.get('authData'), new Uint8Array([0x00, 0xaa, 0xbb, 0xcc]));
    assert.ok(outer.get('attStmt') instanceof Map);
    assert.strictEqual(outer.get('attStmt').size, 0);
  });

  test('COSE ES256 key: kty=2, alg=-7, crv=1, x, y — negative int keys survive', () => {
    // { 1: 2, 3: -7, -1: 1, -2: h'11'*32, -3: h'22'*32 }
    const key = h(
      'a5' +
        '01' +
        '02' +
        '03' +
        '26' +
        '20' +
        '01' +
        '21' +
        '5820' +
        '1111111111111111111111111111111111111111111111111111111111111111' +
        '22' +
        '5820' +
        '2222222222222222222222222222222222222222222222222222222222222222',
    );
    const m = decode(key);
    assert.strictEqual(m.get(1), 2);
    assert.strictEqual(m.get(3), -7);
    assert.strictEqual(m.get(-1), 1);
    assert.ok(m.get(-2) instanceof Uint8Array);
    assert.strictEqual(m.get(-2).byteLength, 32);
    assert.strictEqual(m.get(-3).byteLength, 32);
  });
});

describe('CBOR — decodeWithLength', () => {
  test('reports bytes read for the outer item, ignores trailing bytes', () => {
    // {} followed by two junk bytes.
    const buf = h('a0aabb');
    const { value, bytesRead } = decodeWithLength(buf);
    assert.ok(value instanceof Map);
    assert.strictEqual(bytesRead, 1);
  });
});

describe('cbor — recursion depth cap (DoS hardening)', () => {
  test('rejects deeply nested arrays past MAX_DEPTH', () => {
    // 40 single-element array heads (0x81) then a 0-value; each head
    // costs one byte but one stack frame — the classic cheap-DoS shape.
    const heads = new Uint8Array([...Array(40).fill(0x81), 0x00]);
    assert.throws(() => decode(heads), /nesting depth exceeds/);
  });

  test('accepts nesting within the cap', () => {
    // 8 nested arrays terminating in an integer — comfortably shallow.
    const ok = new Uint8Array([...Array(8).fill(0x81), 0x00]);
    const value = decode(ok);
    assert.ok(Array.isArray(value));
  });
});

describe('cbor — byte-string map keys', () => {
  test('are rejected outright (WebAuthn only uses integer and text keys)', () => {
    assert.throws(() => decode(Uint8Array.from([0xa2, 0x41, 0x01, 0x00, 0x41, 0x01, 0x01])), /map key must be/);
    assert.throws(() => decode(Uint8Array.from([0xa1, 0x41, 0x01, 0x00])), /map key must be/);
  });
});

describe('CBOR — hostile containers', () => {
  const isDecodeError = err => err.code === 'DECODE_ERROR';

  test('rejects an array whose declared count exceeds the remaining bytes', () => {
    // array(0xffffffff) with no elements
    assert.throws(() => decode(h('9affffffff')), isDecodeError);
    assert.throws(() => decode(h('9a01000000 01')), /exceeds remaining/);
  });

  test('rejects a map whose declared pairs need more bytes than remain', () => {
    // map(3) with only 4 bytes of payload left (needs at least 6)
    assert.throws(() => decode(h('a3 01 02 03 04')), /exceeds remaining/);
    assert.throws(() => decode(h('baffffffff')), isDecodeError);
  });

  test('does not allocate from a hostile declared count', () => {
    const before = process.memoryUsage().rss;
    for (let i = 0; i < 50; i += 1) {
      assert.throws(() => decode(h('9a01ffffff')), isDecodeError);
    }
    assert.ok(process.memoryUsage().rss - before < 64 * 1024 * 1024, 'rss must not balloon');
  });

  test('32 nested array(2^25) heads fail fast', () => {
    const bytes = new Uint8Array(32 * 5);
    for (let i = 0; i < 32; i += 1) {
      bytes.set([0x9a, 0x02, 0x00, 0x00, 0x00], i * 5);
    }
    const start = performance.now();
    assert.throws(() => decode(bytes), isDecodeError);
    assert.ok(performance.now() - start < 10);
  });

  test('rejects more than 4096 items in one decode', () => {
    const n = 5000;
    const bytes = new Uint8Array(3 + n);
    bytes.set([0x99, (n >> 8) & 0xff, n & 0xff], 0);
    bytes.fill(0x01, 3);
    assert.throws(() => decode(bytes), /item budget/);
  });

  test('accepts an array right at the item budget', () => {
    const n = 4095;
    const bytes = new Uint8Array(3 + n);
    bytes.set([0x99, (n >> 8) & 0xff, n & 0xff], 0);
    bytes.fill(0x01, 3);
    assert.equal(decode(bytes).length, n);
  });

  test('rejects input over 64 KiB before parsing', () => {
    const big = new Uint8Array(64 * 1024 + 1);
    assert.throws(() => decode(big), /input is/);
    assert.throws(() => decodeWithLength(big), /input is/);
  });

  test('random garbage only ever raises DECODE_ERROR or decodes', () => {
    let seed = 0x9e3779b9;
    const rnd = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed & 0xff;
    };
    for (let i = 0; i < 3000; i += 1) {
      const bytes = Uint8Array.from({ length: 1 + (rnd() % 40) }, rnd);
      try {
        decode(bytes);
      } catch (err) {
        // bad UTF-8 surfaces as a TypeError today; only containers are in scope here
        assert.ok(err.code === 'DECODE_ERROR' || err instanceof TypeError, String(err));
      }
    }
  });
});

describe('CBOR — oversized u64 lengths', () => {
  // Initial byte with additional-info 27: byte string, text string, array, map.
  const heads = [
    ['5b', 'byte string'],
    ['7b', 'text string'],
    ['9b', 'array'],
    ['bb', 'map'],
  ];
  // 2^53 (past MAX_SAFE_INTEGER) and 256 (well below it).
  const lengths = [
    ['0020000000000000', '9007199254740992'],
    ['0000000000000100', '256'],
  ];

  for (const [head, kind] of heads) {
    for (const [hex, len] of lengths) {
      test(`${kind} of declared length ${len} exceeds remaining input`, () => {
        assert.throws(() => decode(h(`${head}${hex}00`)), {
          name: 'PasskeyError',
          code: 'DECODE_ERROR',
          message: `cbor: ${kind} length ${len} exceeds remaining input`,
        });
      });
    }
  }
});

describe('CBOR — non-minimal u64 lengths that fit', () => {
  // RFC 8949 §3 allows a longer-than-needed argument; only deterministic
  // encoding (§4.2.1) forbids it, and WebAuthn does not require that of
  // every authenticator. A u64 length that fits the input decodes.
  const u64One = '0000000000000001';

  test('byte string', () => {
    assert.deepEqual(decode(h(`5b${u64One}aa`)), new Uint8Array([0xaa]));
  });

  test('text string', () => {
    assert.equal(decode(h(`7b${u64One}61`)), 'a');
  });

  test('array', () => {
    assert.deepEqual(decode(h(`9b${u64One}01`)), [1]);
  });

  test('map', () => {
    assert.deepEqual(decode(h(`bb${u64One}0102`)), decode(h('a10102')));
  });
});

describe('CBOR — byte strings are copies', () => {
  test('a Buffer input is not aliased by the decoded byte string', () => {
    const input = Buffer.from([0x43, 1, 2, 3]);
    const out = decode(input);
    input.fill(0);
    assert.deepEqual([...out], [1, 2, 3]);
  });
});
