#!/usr/bin/env bash
#
# Deprecate old versions of every @exortek/* package.
#
# For each package we tell npm "deprecate everything matching this semver
# range" — one call per package, npm handles the version fan-out.
#
# Usage:
#   ./scripts/deprecate.sh              # dry-run (default)
#   ./scripts/deprecate.sh --apply      # actually runs npm deprecate
#   ./scripts/deprecate.sh --undo       # clears deprecation on the same ranges
#
# Requires `npm whoami` to succeed (i.e. `npm login` was run in this shell).

set -euo pipefail

# Format:  <package>|<semver-range-to-deprecate>|<reason-shown-to-users>
#
# Ranges are cumulative — each new release supersedes every prior version.
# When bumping, replace the range (don't stack multiple entries per package).
ENTRIES=(
  # December 2026 releases: every package moved to a new major and every earlier
  # line is end of life (SECURITY.md), so each entry covers all older versions.
  # auth, oauth2 and oidc moved again to 4.0.0, so their 3.x lines are covered too.
  "@exortek/apikey|<2.0.0|Upgrade to @exortek/apikey@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/apikey/upgrading"
  "@exortek/auth|<4.0.0|Upgrade to @exortek/auth@4.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/auth/upgrading"
  "@exortek/challenge|<3.0.0|Upgrade to @exortek/challenge@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/challenge/upgrading"
  "@exortek/crypto|<3.0.0|Upgrade to @exortek/crypto@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/crypto/upgrading"
  "@exortek/jwe|<3.0.0|Upgrade to @exortek/jwe@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/jwe/upgrading"
  "@exortek/jwk|<2.0.0|Upgrade to @exortek/jwk@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/jwk/upgrading"
  "@exortek/jwks|<2.0.0|Upgrade to @exortek/jwks@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/jwks/upgrading"
  "@exortek/jws|<2.0.0|Versions before 2.0.0 accept an HS256 token keyed with an RSA public key passed as PEM bytes. Upgrade to @exortek/jws@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/jws/upgrading"
  "@exortek/jwt|<3.0.0|Versions before 3.0.0 accept an HS256 token keyed with an RSA public key passed as PEM bytes. Upgrade to @exortek/jwt@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/jwt/upgrading"
  "@exortek/magic-link|<4.0.0|Upgrade to @exortek/magic-link@4.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/magic-link/upgrading"
  "@exortek/oauth2|<4.0.0|Versions before 3.0.0 can sign users in without a provider user id, and PAR storage is unbounded. Upgrade to @exortek/oauth2@4.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/oauth2/upgrading"
  "@exortek/oidc|<4.0.0|Upgrade to @exortek/oidc@4.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/oidc/upgrading"
  "@exortek/opaque|<3.0.0|Upgrade to @exortek/opaque@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/opaque/upgrading"
  "@exortek/otp|<2.0.0|Upgrade to @exortek/otp@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/otp/upgrading"
  "@exortek/paseto|<3.0.0|In 2.0.0 the token-pair subpath refuses every key. Upgrade to @exortek/paseto@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/paseto/upgrading"
  "@exortek/passkey|<3.0.0|Versions before 3.0.0 let a crafted attestation certificate allocate unbounded memory. Upgrade to @exortek/passkey@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/passkey/upgrading"
  "@exortek/password|<3.0.0|Upgrade to @exortek/password@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/password/upgrading"
  "@exortek/security|<3.0.0|In versions before 3.0.0 the Fastify plugin lets refused requests reach the route handler. Upgrade to @exortek/security@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/security/upgrading"
  "@exortek/session|<3.0.0|Upgrade to @exortek/session@3.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/session/upgrading"
  "@exortek/ua|<2.0.0|In versions before 2.0.0 the Fastify bot guard lets refused requests reach the route handler. Upgrade to @exortek/ua@2.0.0; earlier lines are end of life. Upgrade notes: https://auth.memet.dev/ua/upgrading"
)

MODE="${1:-dry}"
case "$MODE" in
  --apply) ACTION="apply"   ;;
  --undo)  ACTION="undo"    ;;
  *)       ACTION="dry-run" ;;
esac

if [[ "$ACTION" != "dry-run" ]]; then
  if ! npm whoami >/dev/null 2>&1; then
    echo "npm CLI not authenticated. Run: npm login" >&2
    exit 1
  fi
  echo "npm user: $(npm whoami)"
fi

# Never deprecate a line before its replacement is installable: every entry's
# upper bound (the release users are told to move to) must already be on npm.
if [[ "$ACTION" == "apply" ]]; then
  for row in "${ENTRIES[@]}"; do
    pkg="${row%%|*}"
    rest="${row#*|}"
    range="${rest%%|*}"
    fixed="${range#<}"
    if [[ "$(npm view "${pkg}@${fixed}" version 2>/dev/null)" != "$fixed" ]]; then
      echo "${pkg}@${fixed} is not on npm yet: publish the release first." >&2
      exit 1
    fi
  done
fi

echo "==> deprecate.sh · mode=$ACTION · entries=${#ENTRIES[@]}"
echo

for row in "${ENTRIES[@]}"; do
  pkg="${row%%|*}"
  rest="${row#*|}"
  range="${rest%%|*}"
  reason="${rest#*|}"
  spec="${pkg}@${range}"

  case "$ACTION" in
    apply)
      echo "  $spec"
      echo "    reason: $reason"
      npm deprecate "$spec" "$reason"
      ;;
    undo)
      echo "  $spec (undo)"
      npm deprecate "$spec" ""
      ;;
    dry-run)
      echo "  [dry] npm deprecate '$spec' '$reason'"
      ;;
  esac
done

echo
[[ "$ACTION" == "dry-run" ]] && echo "dry-run complete. Re-run with --apply to deprecate."
exit 0
