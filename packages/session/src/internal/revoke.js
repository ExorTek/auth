/**
 * Flag a session record as revoked, in place. A record revoked without a
 * reason keeps whatever reason it already had.
 *
 * @param {{ revoked?: boolean, revokedReason?: string }} record
 * @param {string} [reason]
 */
export function markRevoked(record, reason) {
  record.revoked = true;
  if (reason) {
    record.revokedReason = reason;
  }
}
