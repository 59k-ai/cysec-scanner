#!/usr/bin/env bash
# Copyright 2026 59k GmbH
# SPDX-License-Identifier: Apache-2.0
#
# The six static engine tarballs of a release (D-15):
#
#   packaging/linux/build-engine-tarballs.sh [--dry-run] <tag> <outdir>
#
#   tag     release tag, stamped into the engine (v0.1.11)
#   outdir  receives cysec-scanner-<tag>-<os>-<arch>.tar.gz for linux, windows
#           and darwin on amd64 and arm64, and one line per tarball in
#           <outdir>/SHA256SUMS.linux (lines for the same names are replaced)
#
# Each tarball holds one directory cysec-scanner-<tag>-<os>-<arch>/ with the
# engine (cysec-scanner, or cysec-scanner.exe on Windows), LICENSE, NOTICE,
# THIRD_PARTY_NOTICES.md and a short README.txt. The engine is built with
# CGO_ENABLED=0 (and CC pointed at a compiler that does not exist, so a cgo
# dependency fails the build instead of linking a libc) and stamped exactly
# as release.yml stamps the Windows and macOS engines.
#
# The archives are reproducible from the same commit and Go: GNU tar with
# sorted names, root ownership, fixed modes and the commit time as mtime
# (SOURCE_DATE_EPOCH, if set, wins), and gzip without a name or timestamp.
# Needs Go, git, GNU tar, gzip and sha256sum. Used by release.yml's
# build-linux job; runs the same on any Linux host.

set -euo pipefail

dry_run=0
args=()
for a in "$@"; do
    case "$a" in
        --dry-run) dry_run=1 ;;
        -h|--help) sed -n '5,25p' "$0"; exit 0 ;;
        -*) echo "unknown option $a" >&2; exit 2 ;;
        *) args+=("$a") ;;
    esac
done
if [ "${#args[@]}" -ne 2 ]; then
    echo "usage: $0 [--dry-run] <tag> <outdir>" >&2
    exit 2
fi
tag="${args[0]}"
case "$tag" in
    v[0-9]*) ;;
    *) echo "tag '$tag' does not look like vX.Y.Z" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "$0")/../.." && pwd)"
targets=(linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64)

if [ "$dry_run" = 1 ]; then
    echo "build-engine-tarballs (dry run), tag $tag -> ${args[1]}"
    for t in "${targets[@]}"; do
        echo "  CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -ldflags \"-s -w -X main.version=$tag\""
        echo "    -> cysec-scanner-$tag-${t%/*}-${t#*/}.tar.gz (engine, LICENSE, NOTICE, THIRD_PARTY_NOTICES.md, README.txt)"
    done
    echo "  GNU tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@SOURCE_DATE_EPOCH | gzip -n"
    echo "  sha256sum lines -> ${args[1]}/SHA256SUMS.linux"
    exit 0
fi

case "$(tar --version 2>/dev/null || true)" in
    *"GNU tar"*) ;;
    *) echo "GNU tar is required (--sort=name); run on Linux or in golang:1.27-bookworm" >&2; exit 1 ;;
esac

mkdir -p "${args[1]}"
outdir="$(cd "${args[1]}" && pwd)"
sums="$outdir/SHA256SUMS.linux"

epoch="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}"
case "$epoch" in ''|*[!0-9]*) echo "no usable SOURCE_DATE_EPOCH ('$epoch')" >&2; exit 1 ;; esac

work="$(mktemp -d "${TMPDIR:-/tmp}/cysec-tarballs.XXXXXX")"
trap 'rm -rf "$work"' EXIT

notices=(LICENSE NOTICE THIRD_PARTY_NOTICES.md)

for t in "${targets[@]}"; do
    goos="${t%/*}"
    goarch="${t#*/}"
    name="cysec-scanner-$tag-$goos-$goarch"
    exe="cysec-scanner"
    [ "$goos" = windows ] && exe="cysec-scanner.exe"
    stage="$work/$name"
    mkdir -p "$stage"

    echo "== $name"
    (cd "$root" && CGO_ENABLED=0 CC=cc-does-not-exist CXX=cxx-does-not-exist GOWORK=off \
        GOOS="$goos" GOARCH="$goarch" \
        go build -trimpath -ldflags "-s -w -X main.version=$tag" \
        -o "$stage/$exe" ./cmd/cysec-scanner)

    # The host can run its own target: the stamp must be the tag.
    if [ "$goos" = "$(go env GOHOSTOS)" ] && [ "$goarch" = "$(go env GOHOSTARCH)" ]; then
        got="$("$stage/$exe" --version)"
        [ "$got" = "$tag" ] || { echo "$name engine reports '$got', want $tag" >&2; exit 1; }
    fi

    for f in "${notices[@]}"; do
        if [ -f "$root/$f" ]; then
            install -m 0644 "$root/$f" "$stage/$f"
        elif [ "$f" != NOTICE ]; then
            echo "$f is missing from the checkout" >&2
            exit 1
        fi
    done

    cat > "$stage/README.txt" <<EOF
Cysec Scanner engine $tag ($goos/$goarch)

$exe is the open-source, read-only network scan engine of Cysec Scanner,
statically linked (no C library needed). Run it from a terminal:

    ./$exe --version
    ./$exe --help
    ./$exe --cidr 192.168.1.0/24 --payload-out scan.json

The engine only reads: it opens no listening socket and changes nothing on
the hosts it scans. The desktop app (Windows MSI/zip, macOS dmg, Linux
AppImage) ships this same engine next to the GUI.

Source, documentation and issues: https://github.com/59k-ai/cysec-scanner
Verify this download against SHA256SUMS on the release page:

    sha256sum -c SHA256SUMS --ignore-missing

Licensed under the Apache License, Version 2.0 (LICENSE). Third-party notices
are in NOTICE and THIRD_PARTY_NOTICES.md.
EOF
    chmod 0644 "$stage/README.txt"
    chmod 0755 "$stage/$exe"

    tarball="$outdir/$name.tar.gz"
    (cd "$work" && tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
        --mode='u+rwX,go+rX,go-w' --mtime="@$epoch" -cf - "$name") | gzip -n -9 > "$tarball"

    sum="$(cd "$outdir" && sha256sum "$name.tar.gz")"
    if [ -f "$sums" ]; then
        awk -v n="$name.tar.gz" '$2 != n' "$sums" > "$sums.tmp"
        mv "$sums.tmp" "$sums"
    fi
    printf '%s\n' "$sum" >> "$sums"
done

echo "== SHA256SUMS.linux"
cat "$sums"
(cd "$outdir" && sha256sum -c --strict --ignore-missing SHA256SUMS.linux)
