#!/bin/sh
# Check the pinned Opengrep Linux x86 binary and its Sigstore signature.
# Usage: verify-opengrep.sh <binary> <signature> <certificate>
# The SHA-256 files and the certificate identity are pinned next to this script.
# cosign must already be on PATH (CI and the scanner image install a pinned build).
# POSIX shell: the scanner Dockerfile runs this stage with /bin/sh.
set -eu

if [ "$#" -ne 3 ]; then
  echo "usage: verify-opengrep.sh <binary> <signature> <certificate>" >&2
  exit 2
fi

binary=$1
signature=$2
certificate=$3
here=$(dirname "$0")

check() {
  file=$1
  pin=$2
  echo "$(tr -d '[:space:]' < "$pin")  $file" | sha256sum -c -
}

check "$binary" "$here/opengrep.sha256"
check "$signature" "$here/opengrep.sig.sha256"
check "$certificate" "$here/opengrep.cert.sha256"

identity=$(tr -d '[:space:]' < "$here/opengrep-cosign-identity")
# The v2.2.0 release publishes a detached signature and certificate, not a Sigstore bundle.
# cosign 3 still accepts --certificate and --signature for that layout (deprecated flags).
cosign verify-blob \
  --certificate "$certificate" \
  --signature "$signature" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$binary"
