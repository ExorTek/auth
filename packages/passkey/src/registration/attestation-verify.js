/**
 * Run the verifier for `fmt` and apply the caller's metadata and trust-anchor
 * policy to its report.
 */

import { getVerifier, normaliseFmtKey } from '../attestation/index.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { attestationInvalid } from '../internal/guards.js';
import { applyMetadata } from './metadata.js';
import { COMPROMISED_STATUSES } from '../mds.js';
import { isString } from '@exortek/shared/predicates';

/**
 * Resolve the per-format options blob a caller supplied via
 * `attestationOptions`. The value at `attestationOptions[fmt]` wins;
 * a hyphen-stripped key (`androidsafetynet` for `android-safetynet`)
 * is accepted as a fallback for callers who prefer a single-word
 * config name. Returns an empty object when nothing matches.
 *
 * Exported for tests — the real code path calls this once per verify.
 *
 * @param {string} fmt
 * @param {Record<string, Record<string, unknown>> | undefined} attestationOptions
 * @returns {Record<string, unknown>}
 */
export function resolveAttestationOptions(fmt, attestationOptions) {
  if (!attestationOptions) {
    return {};
  }
  return attestationOptions[fmt] ?? attestationOptions[normaliseFmtKey(fmt)] ?? {};
}

/**
 * The anchors for `fmt`: the metadata roots of the model when its statement
 * lists any, the caller's otherwise. Refuses a model the metadata rejects.
 *
 * @param {object} params
 * @param {string} params.fmt
 * @param {string} params.aaguid
 * @param {Record<string, Array<unknown>>} params.trustAnchors
 * @param {Record<string, object> | undefined} params.metadata
 * @param {string[] | undefined} params.rejectStatuses
 * @param {boolean | undefined} params.requireMetadata
 * @returns {{ anchors: Array<unknown> | undefined, entry: Record<string, any> | undefined }}
 */
function resolveAnchors({ fmt, aaguid, trustAnchors, metadata, rejectStatuses, requireMetadata }) {
  const configured = trustAnchors[fmt] ?? trustAnchors[normaliseFmtKey(fmt)];
  if (metadata === undefined) {
    return { anchors: configured, entry: undefined };
  }
  return applyMetadata({
    metadata,
    aaguid,
    trustAnchors: configured,
    rejectStatuses: rejectStatuses ?? COMPROMISED_STATUSES,
    requireMetadata: requireMetadata === true,
  });
}

/**
 * Trust-anchor policy. Only a certificate chain verified to a caller-supplied
 * root proves anything about the authenticator's make; every other outcome — an
 * unanchored chain (`'no-anchor'`), `packed` self attestation (`'self'`, signed
 * by the credential key itself) and `none` — proves nothing.
 * `requireTrustAnchor` therefore accepts only `'trust-anchor'`; without it,
 * unanchored attestation is accepted.
 *
 * `requireMetadata` implies the same: the AAGUID a metadata lookup uses is
 * only the authenticator's claim until a chain to the model's roots proves
 * it, so `fmt: 'none'` with a copied AAGUID must not pass.
 *
 * @param {string} fmt
 * @param {{ trustPath: string }} report
 * @param {boolean} requireTrustAnchor
 * @param {boolean} requireMetadata
 */
function assertTrustPolicy(fmt, report, requireTrustAnchor, requireMetadata) {
  if (requireMetadata && report.trustPath !== 'trust-anchor') {
    throw new PasskeyError(
      ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
      `registration.finish: requireMetadata is set, but attestation format "${fmt}" was not verified against ` +
        'a trust anchor, so the AAGUID is unproven',
    );
  }
  if (requireTrustAnchor && report.trustPath !== 'trust-anchor') {
    throw new PasskeyError(
      ErrorCode.ATTESTATION_TRUST_ANCHOR_MISSING,
      `registration.finish: attestation format "${fmt}" was not verified against any trust anchor ` +
        `(pass trustAnchors["${fmt}"], or drop requireTrustAnchor to accept unanchored attestation)`,
    );
  }
}

/**
 * @param {object} params
 * @param {string} params.fmt
 * @param {Map<unknown, unknown>} params.attStmt
 * @param {import('../webauthn/auth-data.js').AttestedCredentialData} params.attestedCredentialData
 * @param {Uint8Array} params.authDataBytes
 * @param {Uint8Array} params.clientDataHash
 * @param {Record<string, Array<unknown>>} params.trustAnchors
 * @param {Record<string, Record<string, unknown>>} params.attestationOptions
 * @param {boolean} params.requireTrustAnchor
 * @param {Record<string, object>} [params.metadata]
 * @param {string[]} [params.rejectStatuses]
 * @param {boolean} [params.requireMetadata]
 * @param {string[]} [params.allowCriticalExtensions]
 * @param {boolean} [params.allowWeakCertAlgorithms]
 */
export function verifyAttestation(params) {
  const { fmt, attStmt, attestedCredentialData, authDataBytes, clientDataHash, attestationOptions } = params;
  const { trustAnchors, metadata, rejectStatuses, requireMetadata, requireTrustAnchor } = params;
  const { allowCriticalExtensions, allowWeakCertAlgorithms } = params;

  const verifier = getVerifier(fmt);
  const aaguid = attestedCredentialData.aaguidString;
  const { anchors: anchorsForFormat, entry } = resolveAnchors({
    fmt,
    aaguid,
    trustAnchors,
    metadata,
    rejectStatuses,
    requireMetadata,
  });
  const formatOptions = resolveAttestationOptions(fmt, attestationOptions);
  let report;
  try {
    report = verifier({
      allowCriticalExtensions,
      allowWeakCertAlgorithms,
      ...formatOptions,
      // The resolved anchors (`trustAnchors` plus metadata roots) and what the
      // authenticator sent go last: options never replace them.
      trustAnchors: anchorsForFormat ?? formatOptions.trustAnchors,
      attStmt,
      authDataBytes,
      clientDataHash,
      attestedCredentialData,
    });
  } catch (err) {
    if (err instanceof PasskeyError) {
      throw err;
    }
    // Attacker-shaped input can make OpenSSL throw its own errors.
    throw attestationInvalid(
      `registration.finish: attestation format "${fmt}" could not be verified (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }

  assertTrustPolicy(fmt, report, requireTrustAnchor, requireMetadata === true);
  if (entry === undefined) {
    return report;
  }
  // The model as the metadata names it, and its current status report.
  return {
    ...report,
    metadata: { name: entry.name, status: isString(entry.status) ? entry.status : undefined },
  };
}
