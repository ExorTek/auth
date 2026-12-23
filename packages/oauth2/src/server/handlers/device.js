/**
 * Device Authorization endpoint (RFC 8628 §3.1–3.2). A device with no
 * browser (CLI, TV, IoT) starts the flow here: it gets a `device_code`,
 * a short user-typed `user_code`, and a `verification_uri` to show the
 * user. The device then polls the token endpoint with the device-code
 * grant while the user approves on a second screen.
 *
 * Device-code phishing is a live 2025–2026 attack vector (an attacker
 * relays the user_code to a victim); the response carries a `warning`
 * field reminding integrators to show the user which app + scopes they
 * are approving. The two codes are unguessable CSPRNG values.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';
import { sampleAlphabet } from '@exortek/shared/sample';

import { ProtocolError, ServerError } from '../errors.js';
import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { randomToken } from '../../internal/state.js';
import { secretDigest } from '../stores-digest.js';
import { DEFAULT_DEVICE_INTERVAL_SEC } from '../grants/device-code.js';
import { json } from '../response.js';
import { postEndpoint } from './_endpoint.js';
import { packResources, requestedResources } from '../security/resource.js';
import { assertWithinCeiling, parseScope, scopeCeiling } from '../security/scope.js';
import { invalidArgument } from '../../internal/guards.js';

const DEFAULT_TTL_MS = 600_000; // 10 minutes
const USER_CODE_ATTEMPTS = 5;
// Crockford-ish alphabet: no 0/O/1/I/L to keep the user_code unambiguous.
const USER_CODE_ALPHABET = 'BCDFGHJKMNPQRSTVWXYZ23456789';

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createDeviceHandler(config) {
  const ttlMs = config.deviceCodeTtlMs ?? DEFAULT_TTL_MS;
  const interval = config.deviceInterval ?? DEFAULT_DEVICE_INTERVAL_SEC;
  const verificationUri = config.deviceVerificationUri ?? `${config.issuer.replace(/\/$/, '')}/device`;

  // The client authenticates by its registered method (RFC 8628 §3.1). A public
  // client (`none`) authenticates by client_id alone; a confidential client must
  // present its credentials here too, not just at the later token-endpoint poll.
  return postEndpoint(config, 'device authorization', async (req, client) => {
    // A server without the device grant could never redeem the code.
    if (!config.grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code')) {
      throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'this server does not offer the device grant');
    }
    if (!client.grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code')) {
      throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client may not use the device grant');
    }

    const scope = parseScope(req.form.scope);
    assertWithinCeiling(scope, scopeCeiling(client, config));
    const deviceCode = randomToken();
    // RFC 8707: bind the requested resource now; the token endpoint uses it.
    const resource = packResources(requestedResources(req.form.resource, config, client));
    const userCode = await freshUserCode(config.stores.device);

    await config.stores.device.save(
      {
        deviceCode: secretDigest(deviceCode),
        userCode,
        clientId: client.clientId,
        scope,
        resource,
        // The token family of this grant, so the first access token and the
        // refresh token belong to one family, as with an authorization code.
        familyId: randomToken(),
        status: 'pending',
      },
      ttlMs,
    );

    const uriComplete = `${verificationUri}?user_code=${encodeURIComponent(userCode)}`;
    return json(200, {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      verification_uri_complete: uriComplete,
      expires_in: Math.floor(ttlMs / 1000),
      interval,
      // Not part of RFC 8628, but a loud reminder against device-code
      // phishing (never auto-approve; show app + scopes to the user).
      warning: 'display the requesting application and scopes to the user before they approve this user_code',
    });
  });
}

/**
 * Build the device-approval API the host application drives from its own
 * verification page: look up the pending request by `user_code`, then
 * approve (binding the authenticated user) or deny it.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 */
export function createDeviceApproval(config) {
  const limit = config.deviceAttemptLimit;
  const attempts = config.stores.attempts;

  // Callers pass `{ key }` (IP / session) so guessing a user_code is bounded
  // per caller. An unknown code has no record to count against. A success
  // never resets the count: otherwise an attacker alternates guesses with
  // lookups of their own valid code.
  //
  // While the limit is on, `key` is required: without one the guesses could
  // not be counted, and a forgotten key would leave guessing unlimited.
  /** @param {{ key?: string }} [options] */
  const enabled = options => {
    if (limit === undefined) {
      return false;
    }
    if (!isNonEmptyString(options?.key)) {
      throw invalidArgument(
        'device user_code calls need { key } (the caller IP or session) while device.attemptLimit is on',
      );
    }
    return true;
  };
  const assertNotLocked = async (/** @type {{ key?: string } | undefined} */ options) => {
    if (
      enabled(options) &&
      (await /** @type {NonNullable<typeof attempts>} */ (attempts).peek(
        /** @type {{ key: string }} */ (options).key,
      )) >= /** @type {NonNullable<typeof limit>} */ (limit).max
    ) {
      throw new OAuth2Error(ErrorCode.RATE_LIMITED, 'too many failed user_code attempts');
    }
  };
  const recordFailure = async (/** @type {{ key?: string } | undefined} */ options) => {
    if (enabled(options)) {
      await /** @type {NonNullable<typeof attempts>} */ (attempts).incr(
        /** @type {{ key: string }} */ (options).key,
        /** @type {NonNullable<typeof limit>} */ (limit).windowMs,
      );
    }
  };

  /**
   * @param {string} userCode
   * @param {{ key?: string }} [options]  caller identity for the attempt limit
   * @returns {Promise<import('../stores.js').DeviceRecord | undefined>}
   */
  const getByUserCode = async (userCode, options) => {
    await assertNotLocked(options);
    const normalized = normalizeUserCode(userCode);
    const record = normalized === undefined ? undefined : await config.stores.device.getByUserCode(normalized);
    if (!record) {
      await recordFailure(options);
    }
    return record;
  };

  // Plain closures, so `const { approve } = server.device` works too.
  return {
    getByUserCode,
    /**
     * @param {string} userCode
     * @param {{ subject: string }} approval
     * @param {{ key?: string }} [options]
     */
    async approve(userCode, approval, options) {
      const record = await getByUserCode(userCode, options);
      if (!record || record.status !== 'pending') {
        throw invalidArgument('no pending device request for this user_code');
      }
      if (!isNonEmptyString(approval?.subject)) {
        throw invalidArgument('approve requires a subject');
      }
      await config.stores.device.update(record.deviceCode, { status: 'approved', subject: approval.subject });
    },
    /**
     * @param {string} userCode
     * @param {{ key?: string }} [options]
     */
    async deny(userCode, options) {
      const record = await getByUserCode(userCode, options);
      if (record && record.status === 'pending') {
        await config.stores.device.update(record.deviceCode, { status: 'denied' });
      }
    },
  };
}

/**
 * Canonical `XXXX-XXXX` form of what a user typed: case, spaces and the
 * hyphen are all optional on input.
 *
 * @param {unknown} input
 * @returns {string | undefined} undefined when it cannot be a user code
 */
export function normalizeUserCode(input) {
  if (typeof input !== 'string') {
    return undefined;
  }
  const code = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return code.length === 8 ? `${code.slice(0, 4)}-${code.slice(4)}` : undefined;
}

/**
 * Generate a user_code no live request is using: a collision would
 * silently repoint another device's pending `user_code`.
 *
 * @param {import('../stores.js').DeviceStore} store
 * @returns {Promise<string>}
 */
async function freshUserCode(store) {
  for (let i = 0; i < USER_CODE_ATTEMPTS; i += 1) {
    const candidate = generateUserCode();
    if (!(await store.getByUserCode(candidate))) {
      return candidate;
    }
  }
  throw new ServerError(ProtocolError.SERVER_ERROR, 'could not allocate a unique user_code', { status: 503 });
}

/** @returns {string} an unambiguous `XXXX-XXXX` user code */
function generateUserCode() {
  const code = sampleAlphabet(USER_CODE_ALPHABET, 8);
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}
