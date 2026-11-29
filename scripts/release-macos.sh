#!/usr/bin/env bash
# Build, sign and notarize the two macOS crate-agent binaries on this Mac.
#
#   scripts/release-macos.sh v1.4.2
#
# The Linux binaries stay on CI (.github/workflows/release.yml), because that build checks
# out the private-mesh dependency. The macOS ones are built here because the Developer ID
# private key lives in this Mac's keychain; the signing and notary keys stay off GitHub
# (Chirag, 2026-11-29). Run this from a clean tree at the commit being tagged, with
# ../private-mesh checked out, then attach the output to the release CI creates for the tag:
#
#   gh release upload v1.4.2 dist/crate-agent-darwin-*
#
# A raw Mach-O cannot carry a stapled ticket, so Gatekeeper checks the binaries online;
# they are signed and submitted because a signature is what that check reads. The
# submission id goes to dist/notarize.env.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TAG="${1:?usage: scripts/release-macos.sh vX.Y.Z}"
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release: tag must look like v1.4.2" >&2; exit 1; }
IDENTITY="${SIGN_IDENTITY:-Developer ID Application: Chirag Patnaik (ZLDMS5J4CF)}"
PROFILE="${NOTARY_PROFILE:-apple-personal-notary}"
WAIT="${NOTARY_WAIT:-60m}"

[ -z "$(git status --porcelain)" ] || { echo "release: the tree has uncommitted changes" >&2; exit 1; }

# The same make targets and VERSION the CI build uses, so `crate-agent version` reports the tag.
make clean dist/crate-agent-darwin-amd64 dist/crate-agent-darwin-arm64 VERSION="$TAG"
for f in dist/crate-agent-darwin-amd64 dist/crate-agent-darwin-arm64; do
	codesign --force --timestamp --options runtime --sign "$IDENTITY" "$f"
	codesign --verify --strict --verbose=2 "$f"
	# The per-file checksum format the release has always used.
	( cd dist && shasum -a 256 "$(basename "$f")" > "$(basename "$f").sha256" )
done
cat dist/*.sha256

ZIP="dist/crate-agent-$TAG-notarize.zip"
( cd dist && ditto -c -k --keepParent crate-agent-darwin-arm64 "$(basename "$ZIP")" \
	&& zip -qg "$(basename "$ZIP")" crate-agent-darwin-amd64 )

LOG="dist/notarize.log"
set +e
xcrun notarytool submit "$ZIP" --keychain-profile "$PROFILE" --wait --timeout "$WAIT" 2>&1 | tee "$LOG"
CODE=${PIPESTATUS[0]}
set -e
ID="$(awk '/^ *id: /{print $2; exit}' "$LOG")"
STATUS="$(awk -F': ' '/^ *status: /{s=$2} END{print s}' "$LOG")"
[ -n "$ID" ] || { echo "release: Apple returned no submission id; read $LOG" >&2; exit 1; }

# Quoted, because the identity carries the team id in parentheses.
cat > dist/notarize.env <<REC
TAG='$TAG'
SUBMISSION_ID='$ID'
STATUS='$STATUS'
IDENTITY='$IDENTITY'
REC
rm -f "$ZIP"

if [ "$CODE" -ne 0 ] || [ "$STATUS" != Accepted ]; then
	echo "release: submission $ID is '$STATUS' (notarytool exit $CODE); upload only after Apple accepts it" >&2
	exit 1
fi
echo "release: $TAG macOS binaries signed and notarized (submission $ID)"
