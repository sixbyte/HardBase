#!/bin/sh
# Writes an SBOM for software that Debian's advisories do not cover (upstream packages, source builds)
# into $1 (rootfs), so that Trivy matches it against the Bitnami vulnerability database. Build stage only.
# Usage: record-component.sh /rootfs <name in the Bitnami database> "$(nginx -v 2>&1)"
# The version is the first dotted number in the last argument.
set -eu
R="$1"; name="$2"; version=$(printf '%s\n' "$3" | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1)
case "$version" in
  "") echo "record-component: no version for $name in '$3'" >&2; exit 1 ;;
  *.*.*) ;;
  *.*) version="$version.0" ;;   # the database uses three parts (PostgreSQL 17.12 -> 17.12.0)
esac
mkdir -p "$R/usr/share/sbom"
cat > "$R/usr/share/sbom/$name.cdx.json" <<S
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    {
      "type": "application",
      "bom-ref": "pkg:bitnami/$name@$version",
      "name": "$name",
      "version": "$version",
      "purl": "pkg:bitnami/$name@$version"
    }
  ]
}
S
