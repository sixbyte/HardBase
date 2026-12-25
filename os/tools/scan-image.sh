#!/bin/sh
# Scans an image with Trivy. Fails on fixable HIGH/CRITICAL vulnerabilities, and also when the scan
# did not cover what it should: Trivy itself exits 0 for an image it cannot read ("Not scanned").
# Usage: scan-image.sh <image> [<extra docker run option> ...]      (needs docker; runs on the host)
set -eu
image="$1"; shift
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:latest}"
# The vulnerability database is kept in a volume, so that it is downloaded once for all images
trivy() {
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v hardbase-trivy:/root/.cache "$@"
}

# 1. What did Trivy recognise? One "class type packages" line per result.
found=$(trivy "$@" "$TRIVY_IMAGE" image --quiet --scanners vuln --list-all-pkgs --format template \
  --template '{{ range . }}{{ .Class }} {{ .Type }} {{ len .Packages }}{{ println }}{{ end }}' "$image")
echo "$image: scan coverage"; echo "$found" | sed 's/^/  /'
missing() { echo "SCAN FAIL: $image: $1 not scanned, so a clean result would mean nothing" >&2; exit 1; }
echo "$found" | grep -qE '^os-pkgs debian [1-9]' || missing "Debian packages were"
# Services built from upstream software also carry an SBOM (record-component.sh)
case "$image" in
  */nginx[:@]*|*/redis[:@]*|*/postgres[:@]*)
    echo "$found" | grep -qE '^lang-pkgs bitnami [1-9]' || missing "the service itself was" ;;
  */sentinel[:@]*|*/sample-web[:@]*)
    echo "$found" | grep -qE '^lang-pkgs gobinary [1-9]' || missing "the Go binary was" ;;
esac

# 2. Vulnerabilities
trivy "$@" "$TRIVY_IMAGE" image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
  --exit-code 1 --format table "$image"
