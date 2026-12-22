import { PasskeyError, ErrorCode } from '../errors.js';
import { isString, isArray, isObject, isBoolean } from '@exortek/shared/predicates';
import { invalidArgument } from '../internal/guards.js';

/**
 * Check an authenticator model against FIDO metadata and collect the trust
 * anchors its metadata statement vouches for.
 *
 * `metadata` is the `buildAaguidIndex()` output. A model is refused when ANY
 * of its status reports is in `rejectStatuses` (default
 * {@link COMPROMISED_STATUSES}) — a model once reported compromised stays
 * suspect even if a later report is a plain certification. An AAGUID the
 * metadata does not list is accepted unless `requireMetadata` is set.
 *
 * @param {object} params
 * @param {Record<string, any>} params.metadata
 * @param {string} params.aaguid  hyphenated AAGUID of the attested credential
 * @param {Array<unknown> | undefined} params.trustAnchors  anchors the caller configured for the format
 * @param {readonly string[]} params.rejectStatuses
 * @param {boolean} params.requireMetadata
 * @returns {{ anchors: Array<unknown> | undefined, entry: object | undefined }}
 */
export function applyMetadata({ metadata, aaguid, trustAnchors, rejectStatuses, requireMetadata }) {
  const entry = metadata[aaguid];
  if (!entry) {
    if (requireMetadata) {
      throw new PasskeyError(
        ErrorCode.MDS_METADATA_MISSING,
        `registration.finish: authenticator ${aaguid} is not in the supplied metadata (requireMetadata is set)`,
      );
    }
    return { anchors: trustAnchors, entry: undefined };
  }

  const reports = isArray(entry.statusReports) ? entry.statusReports : [];
  const bad = reports.find((/** @type {any} */ r) => isString(r?.status) && rejectStatuses.includes(r.status));
  if (bad) {
    throw new PasskeyError(
      ErrorCode.MDS_STATUS_REJECTED,
      `registration.finish: authenticator ${aaguid} (${entry.name}) has a ${bad.status} status report in the FIDO metadata`,
    );
  }

  const roots = entry.statement?.attestationRootCertificates;
  if (roots === undefined || (isArray(roots) && roots.length === 0)) {
    return { anchors: trustAnchors, entry };
  }
  if (!isArray(roots) || roots.some(r => !isString(r) || r.length === 0)) {
    throw new PasskeyError(
      ErrorCode.MDS_BLOB_INVALID,
      `registration.finish: metadata for ${aaguid} has a malformed attestationRootCertificates`,
    );
  }
  const fromMetadata = roots.map(r => new Uint8Array(Buffer.from(r, 'base64')));
  return { anchors: [...(trustAnchors ?? []), ...fromMetadata], entry };
}

/**
 * Validate the `metadata` / `rejectStatuses` / `requireMetadata` options.
 *
 * @param {{ metadata?: unknown, rejectStatuses?: unknown, requireMetadata?: unknown }} options
 */
export function assertMetadataOptions({ metadata, rejectStatuses, requireMetadata }) {
  const bad = (/** @type {string} */ message) => invalidArgument(`registration.finish: ${message}`);
  if (metadata !== undefined && (!isObject(metadata) || isArray(metadata))) {
    throw bad('metadata must be the buildAaguidIndex() result');
  }
  if (rejectStatuses !== undefined && (!isArray(rejectStatuses) || rejectStatuses.some(s => !isString(s)))) {
    throw bad('rejectStatuses must be an array of status strings');
  }
  if (requireMetadata !== undefined && !isBoolean(requireMetadata)) {
    throw bad('requireMetadata must be a boolean');
  }
  if ((rejectStatuses !== undefined || requireMetadata === true) && metadata === undefined) {
    throw bad('rejectStatuses and requireMetadata need metadata');
  }
}
