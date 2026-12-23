#!/usr/bin/env bash
#
# Create a GitHub Release for every published @exortek/* package at its
# current version — tag + the package's top CHANGELOG entry as the notes.
# Run this locally after the Release workflow (release.yml) has published to
# npm; it fills in the GitHub "Releases" page, which the CI publish step does
# not touch.
#
# Idempotent: a package that already has a Release for its current version
# is skipped, so re-runs and unchanged packages are no-ops. `gh release
# create` creates AND pushes the tag atomically.
#
# A tag must point at the commit npm published. Before tagging, the script
# reads `gitHead` from `npm view <name>@<version>` and refuses a package whose
# published commit is not the checked-out HEAD. A version that is not on npm
# yet is skipped. A version published without `gitHead` is tagged at HEAD with
# a warning.
#
# Usage:
#   ./scripts/releases.sh            # dry-run (default) — prints what it would create
#   ./scripts/releases.sh --apply    # actually create the Releases
#
# Requires the `gh` CLI authenticated (check with `gh auth status`) and `npm`.
# Exits 0 when every package was handled, 1 when one was refused.

set -euo pipefail

REPO="ExorTek/auth"
MODE="${1:-dry}"
if [[ "$MODE" == "--apply" ]]; then
  ACTION="apply"
else
  ACTION="dry-run"
fi

if [[ "$ACTION" == "apply" ]]; then
  if ! gh auth status >/dev/null 2>&1; then
    echo "gh CLI not authenticated. Run: gh auth login" >&2
    exit 1
  fi
fi

# Tags point at the currently checked-out commit — run from a checkout whose
# package.json versions match what was published.
sha="$(git rev-parse HEAD)"
echo "==> releases.sh · mode=$ACTION · target=${sha:0:7}"
echo

created=0
skipped=0
refused=0
for dir in packages/*/; do
  name="$(node -p "try{require('./${dir}package.json').name}catch{''}")"
  [[ -z "$name" ]] && continue
  private="$(node -p "try{require('./${dir}package.json').private?'y':'n'}catch{'y'}")"
  [[ "$private" == "y" ]] && continue # @exortek/shared is private — not published
  ver="$(node -p "require('./${dir}package.json').version")"
  tag="${name}@${ver}"

  if gh release view "$tag" -R "$REPO" >/dev/null 2>&1; then
    echo "  skip (exists): $tag"
    skipped=$((skipped + 1))
    continue
  fi

  # The commit npm recorded for this version. E404: not published yet. Any
  # other failure (network, registry) refuses the package rather than guess.
  npm_err="$(mktemp)"
  if ! published="$(npm view "$tag" gitHead 2>"$npm_err")"; then
    if grep -q E404 "$npm_err"; then
      echo "  skip (not on npm): $tag"
      skipped=$((skipped + 1))
    else
      echo "  refuse: npm view $tag failed: $(head -n 1 "$npm_err")" >&2
      refused=$((refused + 1))
    fi
    rm -f "$npm_err"
    continue
  fi
  rm -f "$npm_err"
  if [[ -z "$published" ]]; then
    echo "  warn (npm has no gitHead, tagging HEAD): $tag" >&2
  elif [[ "$published" != "$sha" ]]; then
    echo "  refuse: $tag was published from ${published:0:7}, HEAD is ${sha:0:7}. Check out ${published:0:7} and re-run." >&2
    refused=$((refused + 1))
    continue
  fi

  if [[ "$ACTION" == "apply" ]]; then
    notes="$(mktemp)"
    # Top CHANGELOG block: from the first "## " up to (not including) the next.
    awk '/^## /{c++} c==1{print} c==2{exit}' "${dir}CHANGELOG.md" >"$notes" 2>/dev/null || true
    [[ -s "$notes" ]] || echo "Release $tag" >"$notes"
    gh release create "$tag" -R "$REPO" --target "$sha" --title "$tag" --notes-file "$notes"
    rm -f "$notes"
    echo "  created: $tag"
  else
    echo "  [dry] would create: $tag"
  fi
  created=$((created + 1))
done

echo
echo "==> ${created} to create · ${skipped} skipped · ${refused} refused"
if [[ "$ACTION" == "dry-run" ]]; then
  echo "dry-run complete. Re-run with --apply to create the Releases."
fi
if ((refused > 0)); then
  exit 1
fi
exit 0
