import { describe, test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { verifyChain } from '../../src/x509/chain.js';

const OPENSSL = 'openssl';
const HAS_OPENSSL = (() => {
  try {
    execSync(`${OPENSSL} version`, { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

// Unique per run: parallel test runs must not share key / certificate files.
const WORK = HAS_OPENSSL ? mkdtempSync(join(tmpdir(), 'passkey-ca-constraint-tests-')) : '';
after(() => WORK && rmSync(WORK, { recursive: true, force: true }));

const sh = cmd => execSync(cmd, { stdio: 'ignore' });
const p = name => join(WORK, name);

/**
 * Build a three-cert chain where the middle certificate is a normal
 * end-entity (basicConstraints CA:FALSE) that nonetheless signs a
 * leaf. RFC 5280 §6.1.4 forbids trusting such a signer; verifyChain
 * must reject it even though every signature is cryptographically
 * valid and the DN linkage is intact.
 */
function buildNonCaIssuerChain() {
  // Root CA (self-signed, CA:TRUE).
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${p('root.key')}`);
  sh(
    `${OPENSSL} req -x509 -new -key ${p('root.key')} -sha256 -days 3650 -out ${p('root.pem')} ` +
      `-subj "/CN=Test Root CA" -addext "basicConstraints=critical,CA:TRUE"`,
  );

  // "sub" — signed by root but explicitly NOT a CA.
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${p('sub.key')}`);
  sh(`${OPENSSL} req -new -key ${p('sub.key')} -out ${p('sub.csr')} -subj "/CN=Not A CA"`);
  writeFileSync(p('sub.ext'), 'basicConstraints=critical,CA:FALSE\n');
  sh(
    `${OPENSSL} x509 -req -in ${p('sub.csr')} -CA ${p('root.pem')} -CAkey ${p('root.key')} ` +
      `-CAcreateserial -days 3650 -sha256 -extfile ${p('sub.ext')} -out ${p('sub.pem')}`,
  );

  // Leaf — signed by the non-CA "sub".
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${p('leaf.key')}`);
  sh(`${OPENSSL} req -new -key ${p('leaf.key')} -out ${p('leaf.csr')} -subj "/CN=Leaf"`);
  sh(
    `${OPENSSL} x509 -req -in ${p('leaf.csr')} -CA ${p('sub.pem')} -CAkey ${p('sub.key')} ` +
      `-CAcreateserial -days 3650 -sha256 -out ${p('leaf.pem')}`,
  );

  return {
    root: readFileSync(p('root.pem'), 'utf8'),
    sub: readFileSync(p('sub.pem'), 'utf8'),
    leaf: readFileSync(p('leaf.pem'), 'utf8'),
  };
}

describe(
  'x509 — issuer basicConstraints CA:TRUE (RFC 5280 §6.1.4)',
  {
    skip: !HAS_OPENSSL ? 'openssl not installed' : false,
  },
  () => {
    test('rejects a chain whose intermediate signer is not a CA', () => {
      const { root, sub, leaf } = buildNonCaIssuerChain();
      assert.throws(
        () => verifyChain({ x5c: [leaf, sub], trustAnchors: [root], now: new Date() }),
        /issuer of certificate 0 is not a CA/,
      );
    });

    test('rejects when a non-CA cert is pinned as the terminating anchor-issuer', () => {
      const { sub, leaf } = buildNonCaIssuerChain();
      // Leaf alone, with the non-CA "sub" pinned as anchor. It issued the
      // leaf (DN + signature match) but must not be trusted to do so.
      assert.throws(
        () => verifyChain({ x5c: [leaf], trustAnchors: [sub], now: new Date() }),
        /issuer of certificate 0 is not a CA/,
      );
    });
  },
);

function mintRoot(name, ext) {
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${p(`${name}.key`)}`);
  sh(
    `${OPENSSL} req -x509 -new -key ${p(`${name}.key`)} -sha256 -days 3650 -out ${p(`${name}.pem`)} ` +
      `-subj "/CN=${name}" ${ext.map(e => `-addext "${e}"`).join(' ')}`,
  );
}

function mintSigned(name, issuer, extLines) {
  sh(`${OPENSSL} ecparam -name prime256v1 -genkey -noout -out ${p(`${name}.key`)}`);
  sh(`${OPENSSL} req -new -key ${p(`${name}.key`)} -out ${p(`${name}.csr`)} -subj "/CN=${name}"`);
  writeFileSync(p(`${name}.ext`), `${extLines.join('\n')}\n`);
  sh(
    `${OPENSSL} x509 -req -in ${p(`${name}.csr`)} -CA ${p(`${issuer}.pem`)} -CAkey ${p(`${issuer}.key`)} ` +
      `-CAcreateserial -days 3650 -sha256 -extfile ${p(`${name}.ext`)} -out ${p(`${name}.pem`)}`,
  );
}

const pem = name => readFileSync(p(`${name}.pem`), 'utf8');

describe(
  'x509 — issuer keyUsage and pathLenConstraint (RFC 5280 §4.2.1.3, §4.2.1.9)',
  { skip: !HAS_OPENSSL ? 'openssl not installed' : false },
  () => {
    test('rejects a CA whose keyUsage lacks keyCertSign (enforced by checkIssued)', () => {
      mintRoot('kuRoot', ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,digitalSignature']);
      mintSigned('kuLeaf', 'kuRoot', ['basicConstraints=critical,CA:FALSE']);
      assert.throws(() => verifyChain({ x5c: [pem('kuLeaf')], trustAnchors: [pem('kuRoot')] }));
    });

    test('rejects an intermediate below a pathlen:0 CA, accepts a direct leaf', () => {
      mintRoot('plRoot', ['basicConstraints=critical,CA:TRUE,pathlen:0', 'keyUsage=critical,keyCertSign']);
      mintSigned('plInt', 'plRoot', ['basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign']);
      mintSigned('plLeaf', 'plInt', ['basicConstraints=critical,CA:FALSE']);
      assert.throws(
        () => verifyChain({ x5c: [pem('plLeaf'), pem('plInt')], trustAnchors: [pem('plRoot')] }),
        /allows 0 intermediate/,
      );
      mintSigned('plDirect', 'plRoot', ['basicConstraints=critical,CA:FALSE']);
      verifyChain({ x5c: [pem('plDirect')], trustAnchors: [pem('plRoot')] });
    });
  },
);
