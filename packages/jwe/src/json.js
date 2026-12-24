/**
 * JWE JSON serialization — General + Flattened (RFC 7516 §3.2 / §7.2).
 *
 * The content is encrypted once under a single CEK; each recipient's
 * per-recipient header carries its own `alg` (and `epk` / `apu` / `apv`
 * for ECDH-ES) while the shared `enc` lives in the protected header. The
 * `dir` and bare `ECDH-ES` algorithms fix the CEK themselves, so they
 * are only valid as the sole recipient.
 */

import { KeyObject, randomBytes } from 'node:crypto';
import { isArray, isBytes, isObject, isString } from '@exortek/shared/predicates';
import { DEFAULT_MAX_JSON_SIZE } from '@exortek/shared/token-size';
import { lookup as lookupAlg } from './internal/algorithms.js';
import { lookup as lookupEnc } from './internal/encryptions.js';
import { wrapCek, unwrapCek } from './internal/keymgmt.js';
import { assertAllowed, requireAllowlist } from './internal/allowlist.js';
import { optionalBytes } from './internal/bytes.js';
import { resolveKey } from './internal/resolver.js';
import { contentEncrypt, contentDecrypt } from './internal/content.js';
import {
  applyCritOption,
  assertCritForEncrypt,
  assertHeaderKid,
  assertHeaderObject,
  assertHeaderStringOption,
  assertKnownCriticalHeaders,
  checkCrit,
  decodePlaintext,
  encodePlaintext,
  enforceExpiry,
  mergeProtectedHeaderBag,
  mergeRecipientHeaderBag,
  readLimit,
  resolveClockTolerance,
} from './internal/common.js';
import {
  encode as b64uEncode,
  decode as b64uDecode,
  encodeJson as b64uEncodeJson,
  decodeJson as b64uDecodeJson,
} from './internal/base64url.js';
import { assertObject } from './internal/guards.js';
import { JweError, ErrorCode } from './internal/errors.js';

/**
 * @typedef {import('./internal/keys.js').KeyInput} KeyInput
 * @typedef {import('./decrypt.js').DecryptResult} DecryptResult
 */

/**
 * @typedef {Object} JweRecipientInput
 * @property {KeyInput} key
 * @property {string} alg  Key-management algorithm for this recipient.
 * @property {string} [kid]
 * @property {Record<string, unknown>} [header]  Extra per-recipient (unprotected) header params.
 *   `alg`, `enc`, `zip`, `epk`, `apu`, `apv` and `crit` are refused (INVALID_HEADER); `typ`, `kid`
 *   and `cty` must be strings.
 * @property {string | Buffer | Uint8Array} [apu]
 * @property {string | Buffer | Uint8Array} [apv]
 */

/**
 * @typedef {Object} EncryptJsonOptions
 * @property {string} enc  Content-encryption algorithm (REQUIRED).
 * @property {Record<string, unknown>} [header]  Extra protected-header params. `alg`, `enc`, `zip`,
 *   `epk`, `apu` and `apv` are refused (INVALID_HEADER); `typ`, `kid` and `cty` must be strings. `crit`
 *   may be set here or through `crit`, not both.
 * @property {string[]} [crit]  Critical header names (RFC 7516 §4.1.13); each must be a member of the
 *   protected header. Same option as `@exortek/jwt` and `@exortek/jws` `sign`.
 * @property {string | Buffer | Uint8Array} [aad]  Optional JWE AAD, bound into the tag.
 * @property {string | number} [expiresIn]  When the payload is a JSON object, stamp an `exp` claim
 *   this far in the future (duration string like `'1h'`, or milliseconds).
 */

/**
 * @typedef {Object} GeneralJwe
 * @property {string} protected
 * @property {Array<{ header?: Record<string, unknown>, encrypted_key: string }>} recipients
 * @property {string} iv
 * @property {string} ciphertext
 * @property {string} tag
 * @property {string} [aad]
 */

/**
 * The AEAD input of RFC 7516 §5.1 step 14. Both parts are strict base64url
 * by the time they get here (the protected header has been decoded, the
 * `aad` member checked), so they are plain ASCII.
 *
 * @param {string} encodedProtected
 * @param {string} [encodedAad]
 * @returns {Buffer}
 */
function buildAad(encodedProtected, encodedAad) {
  return Buffer.from(encodedAad === undefined ? encodedProtected : `${encodedProtected}.${encodedAad}`, 'utf8');
}

/**
 * Encrypt into the General JWE JSON serialization.
 *
 * @param {unknown} payload
 * @param {JweRecipientInput[]} recipients
 * @param {EncryptJsonOptions} options
 * @returns {Promise<GeneralJwe>}
 */
export async function encryptJson(payload, recipients, options) {
  assertObject(options, 'encryptJson.options');
  if (!isArray(recipients) || recipients.length === 0) {
    throw new JweError(ErrorCode.INVALID_ARGUMENT, 'encryptJson: recipients must be a non-empty array.');
  }
  if (!isString(options.enc)) {
    throw new JweError(ErrorCode.INVALID_ARGUMENT, 'encryptJson.options.enc is required.');
  }

  const enc = lookupEnc(options.enc);
  const plaintext = encodePlaintext(payload, options);

  const protectedHeader = mergeProtectedHeaderBag({}, options.header, 'encryptJson');
  protectedHeader.enc = options.enc;
  applyCritOption(protectedHeader, options.crit, 'encryptJson');
  assertCritForEncrypt(protectedHeader);
  const encodedProtected = b64uEncodeJson(protectedHeader);
  const encodedAad = options.aad === undefined ? undefined : b64uEncode(optionalBytes(options.aad, 'aad'));
  const aad = buildAad(encodedProtected, encodedAad);

  const sharedCek = recipients.length > 1 ? randomBytes(enc.cekBytes) : undefined;
  /** @type {Buffer | undefined} */
  let cek;
  const jweRecipients = recipients.map(recipient => {
    if (!isString(recipient.alg)) {
      throw new JweError(ErrorCode.INVALID_ARGUMENT, 'encryptJson: each recipient needs a string "alg".');
    }
    const alg = lookupAlg(recipient.alg);
    assertHeaderStringOption('kid', recipient.kid, 'encryptJson');
    const header = mergeRecipientHeaderBag({}, recipient.header, 'encryptJson');
    header.alg = recipient.alg;
    const result = wrapCek(alg, enc, recipient.key, { apu: recipient.apu, apv: recipient.apv }, sharedCek);
    cek = result.cek;
    if (recipient.kid !== undefined) {
      header.kid = recipient.kid;
    }
    Object.assign(header, result.header);
    for (const name of Object.keys(header)) {
      if (Object.hasOwn(protectedHeader, name)) {
        throw new JweError(
          ErrorCode.INVALID_ARGUMENT,
          `encryptJson: "${name}" is set both in options.header and per recipient; JWE headers must be disjoint.`,
        );
      }
    }
    return { header, encrypted_key: b64uEncode(result.encryptedKey) };
  });

  const { iv, ciphertext, tag } = contentEncrypt(enc, /** @type {Buffer} */ (cek), plaintext, aad);

  /** @type {GeneralJwe} */
  const jwe = {
    protected: encodedProtected,
    recipients: jweRecipients,
    iv: b64uEncode(iv),
    ciphertext: b64uEncode(ciphertext),
    tag: b64uEncode(tag),
  };
  if (encodedAad !== undefined) {
    jwe.aad = encodedAad;
  }
  return jwe;
}

/**
 * @typedef {import('./decrypt.js').DecryptOptions} DecryptOptions
 */

const DEFAULT_MAX_RECIPIENTS = 4;

/** Top-level members of a General or Flattened JWE that carry data. */
const JWE_MEMBERS = ['protected', 'unprotected', 'header', 'encrypted_key', 'aad', 'iv', 'ciphertext', 'tag'];

/**
 * Size of a JWE JSON object for the size guard: the UTF-8 length of each
 * string member plus the serialised length of each header object,
 * without re-serialising the whole object (which doubled the cost of a
 * large JWE). Close to the serialised size; it leaves out only the JSON
 * punctuation.
 *
 * @param {Record<string, unknown>} jwe
 * @returns {number}
 */
function measureJwe(jwe) {
  let bytes = 0;
  /** @param {unknown} value */
  const add = value => {
    if (isString(value)) {
      bytes += Buffer.byteLength(/** @type {string} */ (value), 'utf8');
    } else if (isObject(value)) {
      try {
        bytes += Buffer.byteLength(JSON.stringify(value), 'utf8');
      } catch (cause) {
        throw new JweError(ErrorCode.INVALID_TOKEN, 'decryptJson: a header member is not JSON.', { cause });
      }
    }
  };
  for (const name of JWE_MEMBERS) {
    add(jwe[name]);
  }
  if (isArray(jwe.recipients)) {
    for (const recipient of /** @type {Array<Record<string, unknown>>} */ (jwe.recipients)) {
      add(recipient.header);
      add(recipient.encrypted_key);
    }
  }
  return bytes;
}

/**
 * Decrypt a General or Flattened JWE JSON serialization. `maxTokenSize`
 * (default 64 KiB, the sum of the members) and `maxRecipients` (default 4)
 * bound the work before any recipient is tried. When `key` is a single
 * JWK with a `kid`, recipients whose header names another `kid` are
 * skipped without an unwrap attempt.
 *
 * @param {GeneralJwe | Record<string, unknown>} jwe
 * @param {import('./internal/resolver.js').DecryptKey} key  as for `decrypt`; the key is selected per recipient from its joint header
 * @param {DecryptOptions & { maxRecipients?: number }} options
 * @returns {Promise<DecryptResult>}
 */
export async function decryptJson(jwe, key, options) {
  assertObject(options, 'decryptJson.options');
  resolveClockTolerance(options);
  const maxTokenSize = readLimit(options, 'maxTokenSize', DEFAULT_MAX_JSON_SIZE, 'decryptJson');
  const maxRecipients = readLimit(options, 'maxRecipients', DEFAULT_MAX_RECIPIENTS, 'decryptJson');
  const knownCritical = assertKnownCriticalHeaders(options.knownCriticalHeaders, 'decryptJson');
  const algAllowlist = requireAllowlist(options.alg, ErrorCode.MISSING_ALG_ALLOWLIST, 'alg', 'decryptJson');
  const encAllowlist = requireAllowlist(options.enc, ErrorCode.MISSING_ENC_ALLOWLIST, 'enc', 'decryptJson');
  if (!isObject(jwe) || !isString(jwe.protected)) {
    throw new JweError(ErrorCode.INVALID_TOKEN, 'decryptJson: expected a JWE JSON object with a "protected" member.');
  }

  // Bound the work before decoding anything: each recipient is a key
  // unwrap attempt (potentially an ECDH / RSA operation).
  const recipientList = normalizeRecipients(jwe);
  if (recipientList.length > maxRecipients) {
    throw new JweError(
      ErrorCode.INVALID_TOKEN,
      `decryptJson: JWE has ${recipientList.length} recipients, over maxRecipients=${maxRecipients}.`,
    );
  }
  for (const recipient of recipientList) {
    if (!isObject(recipient) || (recipient.header !== undefined && !isObject(recipient.header))) {
      throw new JweError(ErrorCode.INVALID_TOKEN, 'decryptJson: every recipient must be an object.');
    }
  }
  const bytes = measureJwe(jwe);
  if (bytes > maxTokenSize) {
    throw new JweError(
      ErrorCode.TOKEN_TOO_LARGE,
      `decryptJson: JWE is ${bytes} bytes, over the ${maxTokenSize} limit.`,
    );
  }

  const protectedHeader = assertHeaderObject(b64uDecodeJson(/** @type {string} */ (jwe.protected)));
  // The `aad` member must be strict base64url: the tag authenticates its
  // text, and the caller reads the decoded bytes back from the result. A
  // lenient decoder would hand the caller a different value than the one
  // that was authenticated.
  /** @type {Buffer | undefined} */
  let aadBytes;
  if (jwe.aad !== undefined) {
    if (!isString(jwe.aad)) {
      throw new JweError(ErrorCode.INVALID_TOKEN, 'decryptJson: "aad" must be a base64url string.');
    }
    aadBytes = b64uDecode(/** @type {string} */ (jwe.aad));
  }
  const encodedAad = aadBytes === undefined ? undefined : /** @type {string} */ (jwe.aad);
  const aad = buildAad(/** @type {string} */ (jwe.protected), encodedAad);

  /** @type {Buffer | undefined} */
  let cek;
  /** @type {Record<string, unknown> | undefined} */
  let matchedHeader;
  /** @type {import('./internal/encryptions.js').ContentEncryptionDescriptor | undefined} */
  let matchedEnc;
  /** @type {unknown} */
  let lastError;

  const sharedUnprotected = isObject(/** @type {any} */ (jwe).unprotected)
    ? /** @type {Record<string, unknown>} */ (/** @type {any} */ (jwe).unprotected)
    : {};
  assertDisjoint(protectedHeader, sharedUnprotected, 'unprotected');
  // RFC 7516 §4.1.13: `crit` must be integrity protected.
  if ('crit' in sharedUnprotected) {
    throw new JweError(ErrorCode.INVALID_HEADER, '"crit" must appear in the protected header only.');
  }
  /** @type {Record<string, unknown> | undefined} */
  let matchedUnprotected;

  /** @type {{ error: unknown } | undefined} */
  let resolverFailure;

  const singleKid = singleJwkKid(key);

  for (const recipient of recipientList) {
    const perRecipient = recipient.header ?? {};
    // RFC 7516 §7.2.1: protected, shared-unprotected and per-recipient
    // headers MUST be disjoint — an unprotected copy may never shadow a
    // protected value (it would also be reported as protected).
    assertDisjoint(protectedHeader, perRecipient, 'recipient');
    assertDisjoint(sharedUnprotected, perRecipient, 'recipient');
    if ('crit' in perRecipient) {
      throw new JweError(ErrorCode.INVALID_HEADER, '"crit" must appear in the protected header only.');
    }
    const header = { ...protectedHeader, ...sharedUnprotected, ...perRecipient };
    assertHeaderKid(header);
    if (singleKid !== undefined && header.kid !== undefined && header.kid !== singleKid) {
      // Not this caller's key: skip the private-key operation.
      lastError = new JweError(
        ErrorCode.KEY_NOT_FOUND,
        `decryptJson: recipient kid ${JSON.stringify(header.kid)} does not match the key's kid.`,
      );
      continue;
    }
    try {
      assertAllowed(header, algAllowlist, encAllowlist, 'recipient');
      checkCrit(header, knownCritical);
      const alg = lookupAlg(/** @type {string} */ (header.alg));
      const enc = lookupEnc(/** @type {string} */ (header.enc));
      const encryptedKey = recipient.encrypted_key ? b64uDecode(recipient.encrypted_key) : Buffer.alloc(0);
      let recipientKey;
      try {
        recipientKey = await resolveKey(key, header, alg.alg);
      } catch (err) {
        // A resolver that does not know this recipient's key (a JWKS
        // resolver throws its own KEY_NOT_FOUND) means "not this one": try
        // the next recipient. Anything else is an outage, which must not
        // look like a wrong key.
        if (!(err instanceof JweError)) {
          if (isKeyNotFound(err)) {
            throw new JweError(ErrorCode.KEY_NOT_FOUND, err instanceof Error ? err.message : String(err), {
              cause: err,
            });
          }
          resolverFailure = { error: err };
        }
        throw err;
      }
      cek = unwrapCek(alg, enc, recipientKey, header, encryptedKey);
      matchedHeader = header;
      matchedUnprotected = { ...sharedUnprotected, ...perRecipient };
      matchedEnc = enc;
      break;
    } catch (err) {
      if (resolverFailure) {
        throw resolverFailure.error;
      }
      // only JweError means "this recipient did not match"; anything else is a bug
      if (!(err instanceof JweError)) {
        throw err;
      }
      lastError = err;
    }
  }

  if (cek === undefined || matchedEnc === undefined || matchedHeader === undefined) {
    if (lastError instanceof JweError) {
      throw lastError;
    }
    throw new JweError(ErrorCode.KEY_NOT_FOUND, 'decryptJson: no recipient could be decrypted with the supplied key.', {
      cause: lastError,
    });
  }

  const plaintext = contentDecrypt(
    matchedEnc,
    cek,
    b64uDecode(/** @type {string} */ (jwe.iv)),
    b64uDecode(/** @type {string} */ (jwe.ciphertext)),
    b64uDecode(/** @type {string} */ (jwe.tag)),
    aad,
  );

  const payload = decodePlaintext(plaintext);
  enforceExpiry(payload, options);
  // `protectedHeader` is exactly what the tag authenticated; the
  // unprotected members are reported separately, and `header` is the
  // joint header the recipient was processed with.
  return {
    protectedHeader,
    unprotectedHeader: matchedUnprotected,
    header: matchedHeader,
    payload,
    kid: /** @type {string | undefined} */ (matchedHeader.kid),
    aad: aadBytes,
  };
}

/**
 * The `kid` of a single JWK passed as the key, else `undefined` (a key
 * array, a resolver, a KeyObject, raw bytes or a JWK without `kid`).
 *
 * @param {unknown} key
 * @returns {string | undefined}
 */
function singleJwkKid(key) {
  if (!isObject(key) || isArray(key) || isBytes(key) || key instanceof KeyObject) {
    return undefined;
  }
  const kid = /** @type {Record<string, unknown>} */ (key).kid;
  return isString(kid) ? /** @type {string} */ (kid) : undefined;
}

/**
 * A resolver error that says "no such key", whichever package threw it.
 *
 * @param {unknown} err
 * @returns {boolean}
 */
function isKeyNotFound(err) {
  return (
    isObject(err) && /** @type {any} */ (err.code === 'KEY_NOT_FOUND' || /** @type {any} */ (err).keyNotFound === true)
  );
}

/**
 * @param {Record<string, unknown>} a
 * @param {Record<string, unknown>} b
 * @param {string} which
 */
function assertDisjoint(a, b, which) {
  for (const name of Object.keys(b)) {
    if (Object.hasOwn(a, name)) {
      throw new JweError(
        ErrorCode.INVALID_HEADER,
        `header parameter "${name}" appears in more than one header (${which}); RFC 7516 §7.2.1 requires them to be disjoint.`,
      );
    }
  }
}

/**
 * Normalise a General or Flattened JWE into a list of recipients.
 *
 * @param {Record<string, unknown>} jwe
 * @returns {Array<{ header?: Record<string, unknown>, encrypted_key?: string }>}
 */
function normalizeRecipients(jwe) {
  if (isArray(jwe.recipients)) {
    return /** @type {Array<{ header?: Record<string, unknown>, encrypted_key?: string }>} */ (jwe.recipients);
  }
  // Flattened: the single recipient's members sit at the top level.
  return [
    {
      header: isObject(jwe.header) ? /** @type {Record<string, unknown>} */ (jwe.header) : undefined,
      encrypted_key: isString(jwe.encrypted_key) ? /** @type {string} */ (jwe.encrypted_key) : undefined,
    },
  ];
}
