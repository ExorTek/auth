import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import * as base64url from '../src/internal/base64url.js';
import { decode } from '../src/cbor/decode.js';
import { parseClientData } from '../src/webauthn/client-data.js';
import { verifyPacked } from '../src/attestation/packed.js';
import { verifyFidoU2f } from '../src/attestation/fido-u2f.js';
import { verifyApple } from '../src/attestation/apple.js';
import { verifyTpm } from '../src/attestation/tpm.js';
import { verifyAndroidKey } from '../src/attestation/android-key.js';
import { verifyAndroidSafetynet } from '../src/attestation/android-safetynet.js';
import { verifyMdsBlob } from '../src/mds.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';

const enc = new TextEncoder();
const bytes = (...n) => new Uint8Array(n);

function codeOf(fn) {
  try {
    fn();
  } catch (err) {
    return err;
  }
  assert.fail('expected a throw');
}

describe('CBOR text strings keep a leading BOM', () => {
  test('a BOM-prefixed value survives decoding intact', () => {
    // text(4) "\uFEFFab" is 5 bytes in UTF-8, so header 0x65.
    const out = decode(Uint8Array.from([0x65, 0xef, 0xbb, 0xbf, 0x61, 0x62]));
    assert.equal(out, '\uFEFFab');
  });

  test('a BOM-prefixed key is not folded onto its plain twin', () => {
    // {"\uFEFFfmt": 0, "fmt": 0}
    const doc = Uint8Array.from([0xa2, 0x66, 0xef, 0xbb, 0xbf, 0x66, 0x6d, 0x74, 0x00, 0x63, 0x66, 0x6d, 0x74, 0x00]);
    const err = codeOf(() => decode(doc));
    assert.ok(err instanceof PasskeyError);
    assert.equal(err.code, ErrorCode.DECODE_ERROR);
    assert.doesNotMatch(err.message, /duplicate/, 'rejected as a BOM key, not mistaken for a duplicate');
  });

  test('invalid UTF-8 is a DECODE_ERROR, not a TypeError', () => {
    const err = codeOf(() => decode(Uint8Array.from([0x62, 0xc3, 0x28])));
    assert.ok(err instanceof PasskeyError);
    assert.equal(err.code, ErrorCode.DECODE_ERROR);
  });

  test('clientDataJSON with a BOM is rejected as CLIENT_DATA_INVALID', () => {
    const err = codeOf(() => parseClientData(enc.encode('\uFEFF{"type":"webauthn.get"}')));
    assert.equal(err.code, ErrorCode.CLIENT_DATA_INVALID);
  });
});

describe('CBOR map keys are scalar', () => {
  test('integer and text keys are accepted', () => {
    const out = decode(Uint8Array.from([0xa2, 0x01, 0x02, 0x61, 0x61, 0x03]));
    assert.equal(out.get(1), 2);
    assert.equal(out.get('a'), 3);
  });

  for (const [name, doc] of [
    ['array key', [0xa2, 0x81, 0x01, 0x00, 0x81, 0x01, 0x00]],
    ['map key', [0xa1, 0xa1, 0x01, 0x01, 0x00]],
    ['byte-string key', [0xa1, 0x41, 0x01, 0x00]],
    ['boolean key', [0xa1, 0xf5, 0x00]],
    ['null key', [0xa1, 0xf6, 0x00]],
  ]) {
    test(`${name} is rejected (also covers duplicate array keys)`, () => {
      const err = codeOf(() => decode(Uint8Array.from(doc)));
      assert.ok(err instanceof PasskeyError);
      assert.equal(err.code, ErrorCode.DECODE_ERROR);
      assert.match(err.message, /map key/);
    });
  }
});

describe('malformed certificates raise PasskeyError, not an OpenSSL Error', () => {
  const garbage = new Uint8Array(40).fill(7);
  const base = {
    authDataBytes: new Uint8Array(37),
    clientDataHash: new Uint8Array(32),
    attestedCredentialData: {
      credentialPublicKey: new Map([
        [1, 2],
        [3, -7],
      ]),
    },
    trustAnchors: [],
  };
  const sig = bytes(1, 2, 3);
  const cases = {
    packed: () =>
      verifyPacked({
        ...base,
        attStmt: new Map([
          ['alg', -7],
          ['sig', sig],
          ['x5c', [garbage]],
        ]),
      }),
    'fido-u2f': () =>
      verifyFidoU2f({
        ...base,
        attStmt: new Map([
          ['sig', sig],
          ['x5c', [garbage]],
        ]),
        attestedCredentialData: {
          credentialId: bytes(1),
          credentialPublicKey: new Map([
            [1, 2],
            [3, -7],
            [-1, 1],
            [-2, new Uint8Array(32)],
            [-3, new Uint8Array(32)],
          ]),
        },
      }),
    apple: () => verifyApple({ ...base, attStmt: new Map([['x5c', [garbage]]]) }),
    tpm: () =>
      verifyTpm({
        ...base,
        attStmt: new Map([
          ['ver', '2.0'],
          ['alg', -7],
          ['sig', sig],
          ['x5c', [garbage]],
          ['pubArea', bytes(0, 1)],
          ['certInfo', bytes(0, 1)],
        ]),
      }),
    'android-key': () =>
      verifyAndroidKey({
        ...base,
        attStmt: new Map([
          ['alg', -7],
          ['sig', sig],
          ['x5c', [garbage]],
        ]),
      }),
  };
  for (const [fmt, run] of Object.entries(cases)) {
    test(fmt, () => {
      const err = codeOf(run);
      assert.ok(err instanceof PasskeyError, `${fmt}: got ${err?.constructor?.name}: ${err?.message}`);
    });
  }
});

describe('safetynet response is validated before use', () => {
  const attest = response =>
    verifyAndroidSafetynet({
      attStmt: new Map([
        ['ver', '1'],
        ['response', response],
      ]),
      authDataBytes: new Uint8Array(37),
      clientDataHash: new Uint8Array(32),
      attestedCredentialData: {},
      trustAnchors: [],
    });
  const jws = (h, p) => enc.encode(`${base64url.encode(enc.encode(h))}.${base64url.encode(enc.encode(p))}.AAAA`);

  test('invalid UTF-8 response', () => {
    const err = codeOf(() => attest(Uint8Array.from([0xff, 0xfe, 0xfd])));
    assert.ok(err instanceof PasskeyError);
  });

  test('a JSON `null` header', () => {
    const err = codeOf(() => attest(jws('null', '{}')));
    assert.ok(err instanceof PasskeyError);
    assert.equal(err.code, ErrorCode.ATTESTATION_INVALID);
  });

  test('a JSON `null` payload', () => {
    const err = codeOf(() => attest(jws('{"alg":"RS256","x5c":["AA=="]}', 'null')));
    assert.ok(err instanceof PasskeyError);
  });
});

describe('verifyMdsBlob: a header.alg that cannot become a string', () => {
  test('{"toString": 1} is MDS_BLOB_INVALID, not a TypeError', () => {
    const b64u = value => Buffer.from(JSON.stringify(value)).toString('base64url');
    const blob = `${b64u({ alg: { toString: 1 }, x5c: ['AA=='] })}.${b64u({ no: 1 })}.AA`;
    const err = codeOf(() => verifyMdsBlob(blob, { rootAnchors: ['unused'] }));
    assert.ok(err instanceof PasskeyError, String(err));
    assert.equal(err.code, ErrorCode.MDS_BLOB_INVALID);
  });
});

describe('fuzz: only PasskeyError escapes the parsers', () => {
  // Deterministic xorshift so a failure reproduces.
  let seed = 0x2545f491;
  const rand = n => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return (seed >>> 0) % n;
  };
  const seedDoc = Uint8Array.from([
    0xa4, 0x63, 0x66, 0x6d, 0x74, 0x64, 0x6e, 0x6f, 0x6e, 0x65, 0x01, 0x82, 0x01, 0x41, 0xaa, 0x61, 0x78, 0x63, 0xc3,
    0xa9, 0x21, 0xa1, 0x02, 0x40,
  ]);

  test('decode', () => {
    for (let i = 0; i < 20000; i += 1) {
      const buf = i % 2 === 0 ? Uint8Array.from({ length: rand(48) }, () => rand(256)) : Uint8Array.from(seedDoc);
      if (i % 2 === 1) {
        for (let m = 0; m < 1 + rand(4); m += 1) {
          buf[rand(buf.length)] = rand(256);
        }
      }
      try {
        decode(buf);
      } catch (err) {
        assert.ok(err instanceof PasskeyError, `input ${Buffer.from(buf).toString('hex')}: ${err}`);
      }
    }
  });

  test('parseClientData', () => {
    for (let i = 0; i < 2000; i += 1) {
      const buf = Uint8Array.from({ length: rand(40) }, () => rand(256));
      try {
        parseClientData(buf);
      } catch (err) {
        assert.ok(err instanceof PasskeyError, String(err));
      }
    }
  });
});
