/** IP / User-Agent drift detection. A signal for the app; never revokes. */

import { readIp, readUserAgent } from '../fingerprint.js';
import { fire } from '../internal/events.js';

/**
 * Compare the request with the stored record and fire `onDetected` for any
 * drift. Called from `verify` and `rotate`, so a change during a
 * privilege-escalation flow is caught too.
 *
 * @param {import('./types.js').ManagerContext} ctx
 * @param {any} req
 * @param {import('./types.js').SessionRecord} record
 */
export async function detectSuspicious({ suspiciousActivity }, req, record) {
  if (!suspiciousActivity || !record?.uid) {
    return;
  }
  /**
   * @param {string} reason
   * @param {object} previous
   * @param {object} current
   */
  const report = (reason, previous, current) =>
    fire(suspiciousActivity.onDetected, { userId: record.uid, sessionId: record.sid, reason, previous, current });

  const ip = readIp(req);
  if (ip && record.ip && ip !== record.ip) {
    await report('ip-change', { ip: record.ip }, { ip });
  }
  const ua = readUserAgent(req);
  if (ua && record.ua && ua !== record.ua) {
    await report('ua-change', { ua: record.ua }, { ua });
  }
}
