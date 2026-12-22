/**
 * TPM vendor attributes of an AIK certificate (TCG EK Credential Profile
 * §3.2.9): a subjectAltName `directoryName` carrying manufacturer, model and
 * firmware version.
 */

import { findExtension, readTlv, readChildren, decodeOid, contextTag, TAG } from '../asn1/der.js';

const SUBJECT_ALT_NAME_OID = '2.5.29.17';
const DIRECTORY_NAME = contextTag(4);
const FIELDS = Object.freeze({
  '2.23.133.2.1': 'manufacturer',
  '2.23.133.2.2': 'model',
  '2.23.133.2.3': 'firmwareVersion',
});

/**
 * Informational only: the values are whatever the certificate says, and mean
 * something only when the chain was verified against a trust anchor.
 *
 * @param {Uint8Array} certDer
 * @returns {{ manufacturer?: string, model?: string, firmwareVersion?: string } | undefined}
 *   `undefined` when there are none or the extension cannot be parsed
 */
export function readTpmVendor(certDer) {
  try {
    const san = findExtension(certDer, SUBJECT_ALT_NAME_OID);
    if (san === null) {
      return undefined;
    }
    /** @type {Record<string, string>} */
    const out = {};
    const text = new TextDecoder('utf-8', { fatal: true });
    const names = readChildren(readTlv(san).contents).filter(name => name.tag === DIRECTORY_NAME);
    // directoryName is EXPLICIT: [4] { SEQUENCE OF SET OF { type, value } }
    for (const name of names) {
      for (const rdn of readChildren(readTlv(name.contents).contents)) {
        for (const attribute of readChildren(rdn.contents)) {
          const [type, value] = readChildren(attribute.contents);
          if (type?.tag !== TAG.OBJECT_IDENTIFIER || value === undefined) {
            continue;
          }
          const oid = decodeOid(type.contents);
          if (Object.hasOwn(FIELDS, oid)) {
            out[FIELDS[/** @type {keyof typeof FIELDS} */ (oid)]] = text.decode(value.contents);
          }
        }
      }
    }
    return Object.keys(out).length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}
