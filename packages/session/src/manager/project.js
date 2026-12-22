/**
 * Record ↔ public session mapping. `OPTIONAL_FIELDS` is the single list of
 * fields a record may or may not carry; both the projection and `rotate()`
 * copy exactly these.
 */

/**
 * @typedef {import('./types.js').Session} Session
 * @typedef {import('./types.js').SessionRecord} SessionRecord
 */

const OPTIONAL_FIELDS = Object.freeze(['freshAt', 'deviceLabel', 'ip', 'ua', 'impersonatedBy', 'impersonationReason']);

/**
 * @param {Record<string, any>} from
 * @param {Record<string, any>} to
 */
export function copyOptionalFields(from, to) {
  for (const field of OPTIONAL_FIELDS) {
    if (from[field] !== undefined) {
      to[field] = from[field];
    }
  }
}

/**
 * @param {SessionRecord} record
 * @returns {Session}
 */
export function projectSession(record) {
  /** @type {Session} */
  const out = {
    id: record.sid,
    userId: record.uid,
    claims: record.claims,
    issuedAt: record.issuedAt,
    expiresAt: record.expiresAt,
    lastSeenAt: record.lastSeenAt,
    isAnonymous: record.isAnonymous,
  };
  copyOptionalFields(record, out);
  return out;
}
