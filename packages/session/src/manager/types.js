/**
 * @typedef {import('../token.js').SessionTokenPayload} SessionTokenPayload
 * @typedef {import('../stores/memory.js').SessionStore} SessionStore
 * @typedef {import('../stores/memory.js').SessionRecord} SessionRecord
 * @typedef {import('../cookie.js').CookieOptions} CookieOptions
 */

/**
 * @typedef {object} SessionEvents
 * @property {(session: Session) => void | Promise<void>} [onIssue]
 * @property {(session: Session) => void | Promise<void>} [onVerify]
 * @property {(oldId: string, session: Session) => void | Promise<void>} [onRotate]
 * @property {(sessionId: string, reason?: string) => void | Promise<void>} [onRevoke]
 * @property {(reason: string, req: any) => void | Promise<void>} [onDeny]
 * @property {(payload: { userId: string | null, sessionId: string, reason: string, previous: object, current: object }) => void | Promise<void>} [onSuspicious]
 */

/**
 * @typedef {object} SessionManagerConfig
 * @property {string | Buffer | Uint8Array | Array<string | Buffer | Uint8Array>} secret
 * @property {string | number} ttl
 * @property {string | number} idleTtl
 * @property {CookieOptions & { name?: string }} [cookie]
 * @property {SessionStore} [store]
 * @property {boolean} [anonymous=false]
 * @property {string | number} [touchEvery]                 How often `verify` persists a
 *                                                          rolling `lastSeenAt` update to the
 *                                                          store. Defaults to 60s (or half the
 *                                                          idleTtl, whichever is smaller).
 *                                                          Larger values cut store write
 *                                                          traffic; the idle-timeout check
 *                                                          only ever errs by at most this
 *                                                          much. Must be shorter than idleTtl.
 * @property {number} [concurrentLimit]
 * @property {ReadonlyArray<'ip' | 'ua'>} [bindTo]         Fingerprint binding. `'ua'` hashes the full
 *   User-Agent string, so a browser update changes it and ends the session.
 * @property {'strict' | 'soft'} [bindStrictness='strict'] Behaviour on fingerprint mismatch.
 *                                                        `strict` (default) — hard revoke,
 *                                                        verify returns null.
 *                                                        `soft` — report through
 *                                                        `suspiciousActivity.onDetected` with
 *                                                        `reason: 'fingerprint-mismatch'` but
 *                                                        let the request through. Useful for
 *                                                        mobile users who move between wifi
 *                                                        and 5G. Requires a `suspiciousActivity`
 *                                                        handler: construction throws without one.
 * @property {boolean} [impersonation=false]               Enable impersonate() API (requires `impersonationAuthorize`).
 * @property {(ctx: { admin: Session, targetUserId: string, reason?: string, req: any }) => boolean | Promise<boolean>} [impersonationAuthorize]
 *                                                          Decides whether this admin may impersonate this user. Required
 *                                                          with `impersonation: true` — a valid session alone is not authority.
 * @property {string | number} [impersonationTtl='30m']     Absolute lifetime of an
 *                                                          impersonation session. Defaults to
 *                                                          30 minutes — impersonation is a
 *                                                          high-risk mode; the tight window
 *                                                          matches AWS / GCP admin console
 *                                                          patterns and cuts audit surface.
 * @property {number} [maxClaimsBytes=16384]               Largest `claims` object accepted, measured as JSON.
 *                                                          Claims must be JSON data; a `Date` is stored as its
 *                                                          ISO string, the same in every store.
 * @property {boolean} [deviceLabels=false]                Auto-generate device labels from UA.
 * @property {(userAgent: string) => string | undefined} [deviceLabel]
 *                                                          Replaces the built-in labeller, e.g. with a
 *                                                          full UA parser. Implies `deviceLabels`. A
 *                                                          throw or a non-string leaves the session
 *                                                          unlabelled.
 * @property {SessionEvents} [events]                      Audit trail callbacks.
 * @property {boolean | { onDetected?: SessionEvents['onSuspicious'] }} [suspiciousActivity]
 *                                                        IP-change detection.
 */

/**
 * @typedef {object} IssueOptions
 * @property {string | null} [userId=null]
 * @property {object} [claims={}]
 * @property {string} [deviceLabel]
 * @property {boolean} [rememberMe=false]  Doubles the TTL and makes the cookie persistent (`Max-Age`); without it the cookie ends with the browser session.
 * @property {number} [now]
 * @property {any} [req]                    When present, used to sample fingerprint (ip/ua).
 */

/**
 * @typedef {object} Session
 * @property {string} id
 * @property {string | null} userId
 * @property {object} claims
 * @property {number} issuedAt
 * @property {number} expiresAt
 * @property {number} lastSeenAt
 * @property {number} [freshAt]
 * @property {string} [deviceLabel]
 * @property {string} [ip]
 * @property {string} [ua]
 * @property {string} [impersonatedBy]
 * @property {string} [impersonationReason]
 * @property {boolean} isAnonymous
 */

/**
 * @typedef {object} IssueResult
 * @property {string} token
 * @property {string} cookie
 * @property {Session} session
 */

/**
 * Everything the lifecycle modules share: the parsed configuration plus the
 * collaborators built from it.
 *
 * @typedef {ReturnType<typeof import('./config.js').createContext>} ManagerContext
 */

export {};
