/**
 * Minimal X.509 chain verification.
 *
 * WebAuthn attestations carry an `x5c` array of certificates, leaf
 * first, and the RP supplies a set of trust anchors. Verifying the
 * chain means walking leaf → root, checking each certificate's
 * signature against its issuer's public key, until we reach a
 * certificate that is in the RP's trust-anchor set.
 *
 * We do NOT accept a certificate as valid just because it happens
 * to be self-signed (issuer DN == subject DN, self-verified) —
 * that path was the anchor-bypass primitive behind
 * GHSA-6hxq-p678-4hr2 (fixed in `@simplewebauthn/server` 13.3.2).
 * A self-signed cert in `x5c` reaches acceptance ONLY when the RP
 * has explicitly registered it as an anchor.
 *
 * Intermediate certificates are recognised as trust anchors too
 * (matching `@simplewebauthn/server` v13.0 behaviour) — an RP may
 * pin an intermediate rather than the root.
 *
 * Any certificate used as an *issuer* must be a CA (basicConstraints
 * cA = TRUE, RFC 5280 §6.1.4) — see `assertIssuerIsCa`. We do NOT
 * consult revocation (CRL/OCSP): that needs network I/O in the verify
 * hot path plus a cache/offline story, so it is left to the caller /
 * a future opt-in rather than coupling every ceremony to a CA's CRL
 * endpoint availability.
 *
 * Reference: RFC 5280 §6 (Certification Path Validation).
 */

import { X509Certificate } from 'node:crypto';
import { PasskeyError, ErrorCode } from '../errors.js';
import {
  contextTag,
  decodeOid,
  findExtension,
  listExtensions,
  readChildren,
  readTlv,
  signatureAlgorithm,
  TAG,
} from '../asn1/der.js';
import { isString, isArray, isBoolean } from '@exortek/shared/predicates';
import { invalidArgument, attestationInvalid } from '../internal/guards.js';
import { bytesEqual } from '../internal/bytes.js';

/**
 * Parse a DER certificate taken from an attestation statement. Malformed
 * input is attacker-controlled, so an OpenSSL parse failure surfaces as a
 * `PasskeyError` instead of a raw `Error`.
 *
 * @param {Uint8Array} der
 * @param {string} fmt  attestation format, for the message
 * @returns {X509Certificate}
 */
export function parseCert(der, fmt) {
  let cert;
  try {
    cert = parseExactDer(der);
  } catch (err) {
    throw attestationInvalid(`${fmt} attestation: x5c certificate is not valid DER`, {
      cause: err,
    });
  }
  if (cert === undefined) {
    throw attestationInvalid(`${fmt} attestation: x5c entry is not exactly one DER certificate`);
  }
  return cert;
}

/**
 * Parse bytes that must be exactly one DER certificate. OpenSSL also reads
 * PEM, skips anything before the PEM header and ignores bytes after a DER
 * certificate, while the extension walkers in this package read the first
 * TLV of the same bytes. Without this check one x5c entry could be one
 * certificate for the signature and the chain, and another for the
 * extension checks.
 *
 * @param {unknown} der
 * @returns {X509Certificate | undefined}  undefined when the bytes hold more
 *   or other than the certificate OpenSSL parsed
 * @throws {Error} when OpenSSL cannot parse the bytes
 */
export function parseExactDer(der) {
  if (!(der instanceof Uint8Array) || der[0] !== 0x30) {
    return undefined;
  }
  const cert = new X509Certificate(der);
  return bytesEqual(new Uint8Array(cert.raw), der) ? cert : undefined;
}

/**
 * Coerce an input into an `X509Certificate`. Accepts:
 *   - an `X509Certificate` (returned unchanged)
 *   - a `Uint8Array` / `Buffer` of DER bytes
 *   - a PEM string
 *
 * @param {X509Certificate | Uint8Array | Buffer | string} input
 * @returns {X509Certificate}
 */
export function toCertificate(input) {
  if (input instanceof X509Certificate) {
    return input;
  }
  if (isString(input) || input instanceof Uint8Array) {
    try {
      return new X509Certificate(input);
    } catch (err) {
      throw invalidArgument('x509.toCertificate: input is not a valid certificate', {
        cause: err,
      });
    }
  }
  throw invalidArgument('x509.toCertificate: expected X509Certificate, Uint8Array, Buffer, or PEM string');
}

/**
 * Convenience: coerce an array of mixed inputs.
 *
 * @param {Array<X509Certificate | Uint8Array | Buffer | string>} inputs
 * @returns {X509Certificate[]}
 */
export function toCertificates(inputs) {
  if (!isArray(inputs)) {
    throw invalidArgument('x509.toCertificates: expected array');
  }
  return inputs.map(toCertificate);
}

/**
 * Parsed trust anchors per caller array. RPs pass the same anchor bundle to
 * every ceremony; parsing and fingerprinting it each time costs one OpenSSL
 * parse per anchor. Keyed by the array object, so a caller that replaces the
 * array gets a fresh parse. An array whose length changed is parsed again;
 * one mutated in place without a length change is not noticed, so callers
 * must not edit anchor arrays in place.
 *
 * @type {WeakMap<object, { length: number, certificates: X509Certificate[], fingerprints: Set<string> }>}
 */
const anchorCache = new WeakMap();

/**
 * @param {Array<X509Certificate | Uint8Array | Buffer | string>} trustAnchors
 * @returns {{ certificates: X509Certificate[], fingerprints: Set<string> }}
 */
function parseTrustAnchors(trustAnchors) {
  const cached = isArray(trustAnchors) ? anchorCache.get(trustAnchors) : undefined;
  if (cached !== undefined && cached.length === trustAnchors.length) {
    return cached;
  }
  const certificates = toCertificates(trustAnchors);
  const parsed = {
    length: certificates.length,
    certificates,
    fingerprints: new Set(certificates.map(c => c.fingerprint256)),
  };
  anchorCache.set(trustAnchors, parsed);
  return parsed;
}

/**
 * The certificates in `anchors` that may have issued `cert`. We use
 * `X509Certificate#checkIssued`, which compares issuer / subject DN
 * per Node's built-in DN normaliser — safer than comparing the DN
 * strings Node exposes on `.subject` / `.issuer` (their format has
 * changed between Node versions). Several anchors can match: a vendor
 * that re-keys a root keeps its name, and a certificate without an
 * authorityKeyIdentifier matches both.
 *
 * @param {X509Certificate} cert
 * @param {X509Certificate[]} anchors
 * @returns {X509Certificate[]}
 */
function findIssuerAnchors(cert, anchors) {
  return anchors.filter(anchor => cert.checkIssued(anchor));
}

// keyUsage keyCertSign needs no check of its own: X509Certificate#checkIssued
// (OpenSSL X509_check_issued) already refuses an issuer without it.
const BASIC_CONSTRAINTS_OID = '2.5.29.19';

// Critical extensions a chain certificate may carry (RFC 5280 §4.2 plus the
// ones WebAuthn attestation certificates use). A critical extension we do not
// understand must make the certificate unacceptable (RFC 5280 §6.1.3 (a)(4)).
const KNOWN_CRITICAL_OIDS = new Set([
  '2.5.29.9', // subjectDirectoryAttributes
  '2.5.29.14', // subjectKeyIdentifier
  '2.5.29.15', // keyUsage
  '2.5.29.17', // subjectAltName (TPM)
  '2.5.29.18', // issuerAltName
  '2.5.29.19', // basicConstraints
  '2.5.29.30', // nameConstraints
  '2.5.29.31', // cRLDistributionPoints
  '2.5.29.32', // certificatePolicies
  '2.5.29.33', // policyMappings
  '2.5.29.35', // authorityKeyIdentifier
  '2.5.29.36', // policyConstraints
  '2.5.29.37', // extKeyUsage
  '2.5.29.54', // inhibitAnyPolicy
  '1.3.6.1.5.5.7.1.1', // authorityInfoAccess
  '1.3.6.1.4.1.11129.2.1.17', // Android Key Attestation
  '1.3.6.1.4.1.45724.1.1.4', // FIDO AAGUID
  '1.3.6.1.4.1.45724.2.1.1', // FIDO transports
  '1.2.840.113635.100.8.2', // Apple anonymous attestation nonce
]);

// Signature algorithms with a practical collision / preimage break.
const WEAK_SIGNATURE_OIDS = new Map([
  ['1.2.840.113549.1.1.2', 'md2WithRSA'],
  ['1.2.840.113549.1.1.3', 'md4WithRSA'],
  ['1.2.840.113549.1.1.4', 'md5WithRSA'],
  ['1.2.840.113549.1.1.5', 'sha1WithRSA (SHA-1)'],
  ['1.2.840.10045.4.1', 'ecdsa-with-SHA1 (SHA-1)'],
  ['1.2.840.10040.4.3', 'dsa-with-SHA1 (SHA-1)'],
  ['1.3.14.3.2.29', 'sha1WithRSA (SHA-1)'],
]);
const MIN_RSA_BITS = 2048;

// RSASSA-PSS names its hash in the AlgorithmIdentifier parameters, not in
// the OID (RFC 4055 §3.1); an absent hashAlgorithm means SHA-1.
const RSASSA_PSS_OID = '1.2.840.113549.1.1.10';
const SHA1_OID = '1.3.14.3.2.26';
const WEAK_HASH_OIDS = new Map([
  ['1.2.840.113549.2.2', 'MD2'],
  ['1.2.840.113549.2.4', 'MD4'],
  ['1.2.840.113549.2.5', 'MD5'],
  [SHA1_OID, 'SHA-1'],
]);

// EC curves accepted on a chain certificate key (Node's names).
const STRONG_CURVES = new Set(['prime256v1', 'secp384r1', 'secp521r1']);

/**
 * Reject a chain certificate RFC 5280 §6.1.3 would: an unknown critical
 * extension (or a duplicated extension).
 *
 * @param {X509Certificate} cert
 * @param {number} position
 * @param {Set<string>} allowed  extra critical OIDs the caller accepts
 */
function assertCriticalExtensionsKnown(cert, position, allowed) {
  let extensions;
  try {
    extensions = listExtensions(new Uint8Array(cert.raw));
  } catch (err) {
    throw attestationInvalid(
      `x509.verifyChain: certificate ${position} has malformed extensions (${/** @type {Error} */ (err).message})`,
      {
        cause: err,
      },
    );
  }
  for (const { oid, critical } of extensions) {
    if (critical && !KNOWN_CRITICAL_OIDS.has(oid) && !allowed.has(oid)) {
      throw attestationInvalid(
        `x509.verifyChain: certificate ${position} has an unrecognised critical extension ${oid} (pass allowCriticalExtensions to accept it)`,
      );
    }
  }
}

/**
 * The hash OID of an RSASSA-PSS AlgorithmIdentifier's parameters
 * (`RSASSA-PSS-params`, RFC 4055 §3.1): `hashAlgorithm [0]`, SHA-1 when
 * absent.
 *
 * @param {import('../asn1/der.js').Tlv | undefined} parameters
 * @returns {string}
 */
function pssHashOid(parameters) {
  if (parameters === undefined || parameters.tag !== TAG.SEQUENCE) {
    return SHA1_OID;
  }
  const hashField = readChildren(parameters.contents).find(field => field.tag === contextTag(0));
  if (hashField === undefined) {
    return SHA1_OID;
  }
  const hashAlgorithm = readTlv(hashField.contents);
  const id = hashAlgorithm.tag === TAG.SEQUENCE ? readChildren(hashAlgorithm.contents)[0] : undefined;
  if (id === undefined || id.tag !== TAG.OBJECT_IDENTIFIER) {
    throw attestationInvalid('x509.verifyChain: RSASSA-PSS hashAlgorithm has no OID');
  }
  return decodeOid(id.contents);
}

/**
 * The name of the broken algorithm `cert` is signed with, if any.
 *
 * @param {X509Certificate} cert
 * @param {number} position
 * @returns {string | undefined}
 */
function weakSignatureAlgorithm(cert, position) {
  let algorithm;
  let hashOid;
  try {
    algorithm = signatureAlgorithm(new Uint8Array(cert.raw));
    hashOid = algorithm.oid === RSASSA_PSS_OID ? pssHashOid(algorithm.parameters) : undefined;
  } catch (err) {
    throw attestationInvalid(
      `x509.verifyChain: certificate ${position} has a malformed signatureAlgorithm (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }
  if (hashOid !== undefined) {
    const hash = WEAK_HASH_OIDS.get(hashOid);
    return hash === undefined ? undefined : `RSASSA-PSS with ${hash}`;
  }
  return WEAK_SIGNATURE_OIDS.get(algorithm.oid);
}

/**
 * Reject a chain certificate signed with a broken hash (RSASSA-PSS
 * included), or carrying a weak key: RSA (`rsa` or `rsa-pss`) under 2048
 * bits, an EC key off P-256 / P-384 / P-521, or DSA.
 *
 * @param {X509Certificate} cert
 * @param {number} position
 */
function assertStrongAlgorithms(cert, position) {
  const waive = 'pass allowWeakCertAlgorithms to accept it';
  const weak = weakSignatureAlgorithm(cert, position);
  if (weak) {
    throw attestationInvalid(
      `x509.verifyChain: certificate ${position} is signed with a weak algorithm (${weak}); ${waive}`,
    );
  }
  const key = cert.publicKey;
  const type = key.asymmetricKeyType;
  if (type === 'rsa' || type === 'rsa-pss') {
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < MIN_RSA_BITS) {
      throw attestationInvalid(
        `x509.verifyChain: certificate ${position} has a ${bits}-bit ${type} key (minimum ${MIN_RSA_BITS}); ${waive}`,
      );
    }
  } else if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (curve === undefined || !STRONG_CURVES.has(curve)) {
      throw attestationInvalid(
        `x509.verifyChain: certificate ${position} has an EC key on curve ${curve ?? 'unknown'} (accepted: P-256, P-384, P-521); ${waive}`,
      );
    }
  } else if (type === 'dsa') {
    throw attestationInvalid(`x509.verifyChain: certificate ${position} has a DSA key; ${waive}`);
  }
}

/**
 * Look up whether `cert` is in the anchor set. Byte-equal DER
 * (via SHA-256 fingerprint) is the canonical identity check — DN
 * comparison alone is insufficient because two authorities can
 * share a DN.
 *
 * @param {X509Certificate} cert
 * @param {Set<string>} anchorFingerprints  hex-uppercase SHA-256 (Node default)
 * @returns {boolean}
 */
function isAnchor(cert, anchorFingerprints) {
  return anchorFingerprints.has(cert.fingerprint256);
}

/**
 * Assert that a certificate acting as an *issuer* is actually a CA
 * (RFC 5280 §6.1.4 — basicConstraints cA MUST be TRUE for any cert
 * that signs another). Node exposes this as the boolean `.ca` getter.
 *
 * Without this, a leaf/end-entity certificate legitimately issued by a
 * trusted root (a TLS server cert from the same CA, say) could be
 * slotted in as an "intermediate" to sign a forged attestation leaf,
 * and the chain would otherwise validate.
 *
 * @param {X509Certificate} signer
 * @param {number} position  index of the cert being signed (for the message)
 */
function assertIssuerIsCa(signer, position) {
  if (signer.ca !== true) {
    throw attestationInvalid(
      `x509.verifyChain: issuer of certificate ${position} is not a CA (basicConstraints cA must be TRUE): ${signer.subject.replace(/\n/g, ' ')}`,
    );
  }
  // RFC 5280 §4.2.1.9: pathLenConstraint caps how many intermediate CA
  // certificates may follow this one. Below the signer of chain[position]
  // sit the `position` intermediates chain[1..position] (the leaf,
  // chain[0], does not count).
  const pathLen = readPathLen(new Uint8Array(signer.raw));
  if (pathLen !== null && position > pathLen) {
    throw attestationInvalid(
      `x509.verifyChain: issuer of certificate ${position} allows ${pathLen} intermediate CA(s) below it; found ${position}`,
    );
  }
}

/**
 * @param {Uint8Array} der
 * @returns {number | null}  basicConstraints pathLenConstraint, or null when absent
 */
function readPathLen(der) {
  const ext = findExtension(der, BASIC_CONSTRAINTS_OID);
  if (ext === null) {
    return null;
  }
  const fields = readChildren(readTlv(ext).contents);
  const integer = fields.find(f => f.tag === TAG.INTEGER);
  if (!integer) {
    return null;
  }
  let value = 0;
  for (const byte of integer.contents) {
    value = value * 256 + byte;
  }
  return value;
}

/**
 * Reject a call `verifyChain` cannot judge.
 *
 * @param {object} params
 * @param {X509Certificate[]} params.chain
 * @param {X509Certificate[]} params.anchors
 * @param {Date} params.now
 * @param {string[] | undefined} params.allowCriticalExtensions
 * @param {boolean} params.allowWeakCertAlgorithms
 */
function assertChainOptions({ chain, anchors, now, allowCriticalExtensions, allowWeakCertAlgorithms }) {
  if (chain.length === 0) {
    throw attestationInvalid('x509.verifyChain: x5c is empty');
  }
  if (anchors.length === 0) {
    throw new PasskeyError(
      ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
      'x509.verifyChain: trustAnchors is empty — no chain would ever terminate',
    );
  }
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw invalidArgument('x509.verifyChain: `now` must be a valid Date');
  }

  if (
    allowCriticalExtensions !== undefined &&
    (!isArray(allowCriticalExtensions) || allowCriticalExtensions.some(o => !isString(o)))
  ) {
    throw invalidArgument('x509.verifyChain: allowCriticalExtensions must be an array of OID strings');
  }
  if (!isBoolean(allowWeakCertAlgorithms)) {
    throw invalidArgument('x509.verifyChain: allowWeakCertAlgorithms must be a boolean');
  }
}

const signatureMismatch = (/** @type {number} */ i) =>
  attestationInvalid(`x509.verifyChain: certificate ${i} signature does not verify against its issuer`);

/**
 * Find the certificate that signed `chain[i]` and check its signature.
 * Preference: the next certificate in the supplied chain. Falling back to an
 * anchor whose subject DN matches the current certificate's issuer DN is
 * what makes termination possible when the RP pinned a root/intermediate
 * that the authenticator did not embed in x5c. Every such anchor is tried;
 * the first that is an acceptable CA and whose key verifies wins.
 *
 * @param {X509Certificate[]} chain
 * @param {number} i
 * @param {X509Certificate[]} anchors
 * @param {Date} now
 */
function verifySignedByIssuer(chain, i, anchors, now) {
  const current = chain[i];
  if (i + 1 < chain.length) {
    const next = chain[i + 1];
    if (!current.checkIssued(next)) {
      throw attestationInvalid(`x509.verifyChain: certificate ${i} not issued by certificate ${i + 1} (DN mismatch)`);
    }
    assertIssuerIsCa(next, i);
    if (!current.verify(next.publicKey)) {
      throw signatureMismatch(i);
    }
    return;
  }
  const candidates = findIssuerAnchors(current, anchors);
  if (candidates.length === 0) {
    // This is the branch that stops a self-signed x5c leaf/root
    // from bypassing the anchor set — the CVE fix. If the
    // certificate is self-signed and not itself in `anchors`,
    // `findIssuerAnchors` cannot find any candidate (its issuer
    // DN only ever matches its own subject), and we throw here.
    throw attestationInvalid(
      `x509.verifyChain: no trust anchor terminates chain (leaf-most orphan subject: ${current.subject.replace(/\n/g, ' ')})`,
    );
  }
  /** @type {unknown} */
  let firstFailure;
  for (const anchor of candidates) {
    try {
      assertIssuerIsCa(anchor, i);
      // An anchor located by issuer lookup is not in x5c, so the loop never
      // sees it: its own validity window has to be checked here.
      assertWithinValidity(anchor, now, 'trust anchor');
    } catch (err) {
      firstFailure ??= err;
      continue;
    }
    if (current.verify(anchor.publicKey)) {
      return;
    }
  }
  // Report why an anchor that matched by name was unusable; a plain
  // signature mismatch only when every candidate was a usable CA.
  throw firstFailure ?? signatureMismatch(i);
}

/**
 * Refuse a certificate outside its validity window. `validFromDate` /
 * `validToDate` exist only from Node 22.10; before that they read
 * `undefined` and a plain comparison with them is always false, so the
 * window would silently go unchecked. Fall back to parsing the
 * `validFrom` / `validTo` strings, and refuse a window neither can read.
 *
 * @param {X509Certificate} cert
 * @param {Date} now
 * @param {string} label  e.g. `certificate 0`, `trust anchor`
 */
function assertWithinValidity(cert, now, label) {
  const notBefore = cert.validFromDate ?? new Date(cert.validFrom);
  const notAfter = cert.validToDate ?? new Date(cert.validTo);
  if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime())) {
    throw attestationInvalid(
      `x509.verifyChain: ${label} has an unreadable validity window (${cert.validFrom} – ${cert.validTo})`,
    );
  }
  if (now < notBefore || now > notAfter) {
    throw attestationInvalid(
      `x509.verifyChain: ${label} outside validity window at ${now.toISOString()} (${cert.validFrom} – ${cert.validTo})`,
    );
  }
}

/**
 * Verify a leaf-first certificate chain against a trust anchor set.
 *
 * Throws on any failure with a message that names the offending
 * position in the chain. Returns silently on success.
 *
 * Algorithm:
 *   for each certificate in the chain (leaf → root):
 *     - reject if outside its validity window at `now`
 *     - stop if this certificate is itself in the anchor set
 *     - otherwise locate the signer — next in the chain, or, if
 *       we've exhausted the chain, an anchor whose subject matches
 *       this certificate's issuer
 *     - reject if no such signer exists
 *     - verify DN linkage (`checkIssued`) and cryptographic
 *       signature (`verify(publicKey)`) against the signer
 *
 * @param {object} params
 * @param {Array<X509Certificate | Uint8Array | Buffer | string>} params.x5c
 *   Leaf first. Must be non-empty.
 * @param {Array<X509Certificate | Uint8Array | Buffer | string>} params.trustAnchors
 *   Root and/or intermediate certificates the RP trusts. Empty means
 *   the chain has no acceptable termination — the call will always
 *   throw. Callers that want to skip chain validation should not
 *   call this function. The parsed anchors are cached per array: reuse
 *   one array across calls, and replace it rather than edit it in place.
 * @param {Date} [params.now]  clock reference for validity checks
 * @param {string[]} [params.allowCriticalExtensions]
 *   Extra critical-extension OIDs to accept. A critical extension that is
 *   neither well known nor listed here makes the certificate unacceptable.
 * @param {boolean} [params.allowWeakCertAlgorithms=false]
 *   Accept chain certificates signed with SHA-1 / MD5 (RSASSA-PSS
 *   included), or holding an RSA / RSASSA-PSS key under 2048 bits, an EC
 *   key off P-256 / P-384 / P-521, or a DSA key. Trust anchors are never
 *   judged on their own algorithm.
 */
export function verifyChain({
  x5c,
  trustAnchors,
  now = new Date(),
  allowCriticalExtensions,
  allowWeakCertAlgorithms = false,
}) {
  const chain = toCertificates(x5c);
  const { certificates: anchors, fingerprints: anchorFingerprints } = parseTrustAnchors(trustAnchors);

  assertChainOptions({ chain, anchors, now, allowCriticalExtensions, allowWeakCertAlgorithms });
  const allowedCritical = new Set(allowCriticalExtensions ?? []);

  for (let i = 0; i < chain.length; i += 1) {
    const current = chain[i];

    assertWithinValidity(current, now, `certificate ${i}`);

    // Chain terminates as soon as we reach a certificate the RP
    // trusts. Everything below has already been signature-verified.
    if (isAnchor(current, anchorFingerprints)) {
      return;
    }

    // Below this point `current` is a certificate the authenticator supplied
    // (the caller trusts anchors explicitly, so those are exempt).
    assertCriticalExtensionsKnown(current, i, allowedCritical);
    if (!allowWeakCertAlgorithms) {
      assertStrongAlgorithms(current, i);
    }

    verifySignedByIssuer(chain, i, anchors, now);
  }

  // Reaching this point means the last certificate in `chain`
  // wasn't itself an anchor but WAS signature-verified against an
  // anchor found via `findIssuerAnchors`. Chain accepted.
}

/**
 * Re-wrap an error thrown by {@link verifyChain} for an attestation verifier.
 * A chain that fails validation keeps its own code (`ATTESTATION_INVALID`);
 * `ATTESTATION_TRUST_ANCHOR_MISSING` stays reserved for "no anchor was
 * supplied or matched by policy", not for "an anchor was supplied and the
 * chain did not reach it".
 *
 * @param {string} prefix  message prefix naming the attestation format
 * @param {unknown} err
 * @returns {PasskeyError}
 */
export function chainFailure(prefix, err) {
  const message = err instanceof Error ? /** @type {Error} */ (err).message : String(err);
  const code = err instanceof PasskeyError && err.code ? err.code : ErrorCode.ATTESTATION_INVALID;
  return new PasskeyError(code, `${prefix}: ${message}`, { cause: err });
}
