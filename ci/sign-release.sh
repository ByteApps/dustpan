#!/usr/bin/env bash
# Signs the offline page, or checks its signature. Used by .github/workflows/release.yml and ci/release.py.
#   ci/sign-release.sh sign   <version> <commit> <sha256> <file>   the secret key comes on stdin, in base64
#   ci/sign-release.sh verify <version> <commit> <file>            checks <file>.asc and <file>.sha256
# The signature also names the version and the commit, in a notation, so an older file cannot pass as a newer one.
# gpg gets a keyring of its own, which is gone afterwards. Never add set -x.
set -euo pipefail
umask 077

FINGERPRINT=DBCD295B174628A6E07601224D1336EAA15448AB  # ci/release-key.asc
NOTATION=release@byteapps.com

die() { echo "sign-release: $*" >&2; exit 1; }
sha256() { shasum -a 256 < "$1" | cut -c1-64; }

mode=${1:-} version=${2:-} commit=${3:-}
[[ $mode$# == sign5 || $mode$# == verify4 ]] || die "usage: see the top of this file"
[[ $version =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$ ]] || die "the version must look like 1.6.1"
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die "the commit must be 40 hex digits"
file=${!#}
[ -f "$file" ] || die "no file $file"

# Under /tmp: the path of the agent's socket may have about 100 characters only.
GNUPGHOME=$(mktemp -d /tmp/sr.XXXXXX)
export GNUPGHOME
cleanup() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "$GNUPGHOME" 2>/dev/null || { sleep 1; rm -rf "$GNUPGHOME"; }
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$mode" = sign ]; then
  rm -f "$file.asc"
  [ "$(sha256 "$file")" = "$4" ] || die "this is not the file that was built"
  base64 -d 2>/dev/null | gpg --batch --quiet --import >/dev/null 2>&1 || die "no usable key on stdin"
  found=$(gpg --batch --with-colons --list-secret-keys 2>/dev/null |
    awk -F: '$1 == "sec" { p = 1 } $1 == "fpr" && p { print $10; p = 0 }')
  [ "$found" = "$FINGERPRINT" ] || die "this is not the key $FINGERPRINT; nothing was signed"
  gpg --batch --quiet --armor --local-user "$FINGERPRINT!" --set-notation "$NOTATION=v$version $commit" \
    --output "$file.asc" --detach-sign "$file"
  echo "sign-release: signed v$version with $FINGERPRINT"
else
  gpg --batch --quiet --import "$(dirname "$0")/release-key.asc" || die "cannot read release-key.asc"
  gpg --batch --status-fd 3 --verify "$file.asc" "$file" 3>"$GNUPGHOME/status" || die "the signature is not valid"
  # One signature only. gpg says EXPKEYSIG or REVKEYSIG in place of GOODSIG when the key has expired or was revoked.
  awk -v f="$FINGERPRINT" '$2 == "NEWSIG" { n++ } $2 == "GOODSIG" { g++ } $2 == "VALIDSIG" && $3 == f { v++ }
    END { exit !(n == 1 && g == 1 && v == 1) }' "$GNUPGHOME/status" || die "not signed by $FINGERPRINT"
  # gpg splits a long value over several lines and writes a space as %20.
  says=$(awk '$2 == "NOTATION_NAME" { printf "%s=", $3 } $2 == "NOTATION_DATA" { printf "%s", $3 }' "$GNUPGHOME/status")
  [ "$says" = "$NOTATION=v$version%20$commit" ] || die "the signature is not for v$version from $commit, it says: $says"
  [ "$(cat "$file.sha256")" = "$(sha256 "$file")  $(basename "$file")" ] || die "the .sha256 does not match"
  echo "sign-release: $(basename "$file") is v$version from $commit, signed by $FINGERPRINT"
fi
