#!/usr/bin/env bash
# Copyright 2026 59k GmbH
# SPDX-License-Identifier: Apache-2.0
#
# Linux release build: the scanner GUI with the engine beside it, as one
# x86_64 AppImage (D-15).
#
#   packaging/linux/build-appimage.sh [--dry-run] <tag> <outdir>
#
#   tag     release tag, stamped into the engine (v0.1.11)
#   outdir  receives cysec-scanner-<tag>-x86_64.AppImage and its line in
#           <outdir>/SHA256SUMS.linux (a line for the same name is replaced)
#
# Qt comes from $QT_ROOT_DIR (install-qt-action sets it) or $QMAKE: the
# linux_gcc_64 kit of the ship toolchain release.yml uses everywhere.
#
# Build it on Debian 12 (release.yml runs it in debian:12, pinned by digest):
# the GUI links the build host's glibc, and GLIBC_2.36 (Debian 12, Ubuntu
# 24.04, Fedora 37 and later have it) is the floor this AppImage promises. A gate below
# fails the build if any ELF in the AppDir needs a newer glibc symbol.
#
# Steps:
#   1. the AppImage tools from tool-pins.txt, each checked with `sha256sum -c`
#      before it runs (nothing downloaded runs unverified);
#   2. the static engine (CGO_ENABLED=0, linux/amd64), stamped with the tag;
#   3. the GUI, Release, no tests;
#   4. an AppDir: usr/bin/cysec-scanner-gui and usr/bin/cysec-scanner side by
#      side (the GUI only looks for the engine next to itself), desktop
#      entry, icon, and in usr/share/doc/cysec-scanner the licence texts: the
#      repository's LICENSE, NOTICE and THIRD_PARTY_NOTICES.md plus the LGPLv3
#      and GPLv3 texts Qt is used under;
#   5. linuxdeploy --plugin qt: Qt libraries, the QML imports of gui/app and
#      gui/src, and the xcb, Wayland and offscreen platform plugins;
#   6. gates: engine --version is the tag; highest GLIBC_ symbol <= 2.36;
#   7. appimagetool with the pinned type2 runtime (--runtime-file);
#   8. gate: the AppImage starts offscreen (APPIMAGE_EXTRACT_AND_RUN=1,
#      QT_QPA_PLATFORM=offscreen), is still running after 6 s and logs no
#      missing QML module or Qt plugin.
#
# The AppImage is not signed (Phase 17 signs SHA256SUMS). Needs Go, git,
# CMake >= 3.21, Ninja, a C++17 compiler, curl, file, binutils (objdump),
# setsid and the X11/Wayland/GL libraries Qt's plugins link (see release.yml).
# CYSEC_TOOLS_DIR caches the verified tools between runs (re-checked on use).

set -euo pipefail

dry_run=0
args=()
for a in "$@"; do
    case "$a" in
        --dry-run) dry_run=1 ;;
        -h|--help) sed -n '5,43p' "$0"; exit 0 ;;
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
here="$root/packaging/linux"
pins="$here/tool-pins.txt"
glibc_max="2.36"
name="cysec-scanner-$tag-x86_64.AppImage"
tools_list=(linuxdeploy linuxdeploy-plugin-qt appimagetool type2-runtime)

die() { echo "build-appimage: $*" >&2; exit 1; }

# pin NAME -> the SHA-256 column of a sha256 row; source_of NAME -> the URL.
pin() {
    local kind value
    read -r kind value < <(awk -v n="$1" '$1 == n { print $2, $3; exit }' "$pins")
    [ "${kind:-}" = sha256 ] || die "$1 is not pinned by sha256 in $pins"
    printf '%s\n' "$value"
}
source_of() { awk -v n="$1" '$1 == n { print $4; exit }' "$pins"; }

if [ "$dry_run" = 1 ]; then
    cat <<EOF
build-appimage (dry run), tag $tag -> ${args[1]}/$name
  1. tools:    $(for t in "${tools_list[@]}"; do printf '%s ' "$t"; done)
               curl --proto =https from tool-pins.txt, then sha256sum -c against the pinned SHA-256
  2. engine:   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.version=$tag"
  3. GUI:      cmake -G Ninja -DCMAKE_BUILD_TYPE=Release -DCYSEC_GUI_BUILD_TESTS=OFF, target cysec-scanner-gui
  4. AppDir:   usr/bin/cysec-scanner-gui + usr/bin/cysec-scanner, desktop entry, icon,
               usr/share/doc/cysec-scanner/{LICENSE,NOTICE,THIRD_PARTY_NOTICES.md,LGPL-3,GPL-3}
  5. linuxdeploy --plugin qt  QML_SOURCES_PATHS=gui/app:gui/src  EXTRA_QT_MODULES="svg;waylandcompositor"
               platform plugins xcb + wayland + offscreen
  6. gates:    engine --version = $tag; highest GLIBC_ symbol over every ELF <= GLIBC_$glibc_max
  7. appimagetool --runtime-file <pinned type2 runtime> -> $name
  8. gate:     APPIMAGE_EXTRACT_AND_RUN=1 QT_QPA_PLATFORM=offscreen start, alive after 6 s, no missing module/plugin
  9. sha256sum line -> ${args[1]}/SHA256SUMS.linux
EOF
    exit 0
fi

[ "$(uname -m)" = x86_64 ] || die "the AppImage is x86_64; build it on an x86_64 host"
for tool in go git cmake ninja c++ curl file objdump sha256sum setsid; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done

mkdir -p "${args[1]}"
outdir="$(cd "${args[1]}" && pwd)"
sums="$outdir/SHA256SUMS.linux"

qmake="${QMAKE:-}"
if [ -z "$qmake" ] && [ -n "${QT_ROOT_DIR:-}" ]; then qmake="$QT_ROOT_DIR/bin/qmake"; fi
[ -n "$qmake" ] && [ -x "$qmake" ] || die "no qmake: set QT_ROOT_DIR (or QMAKE) to the Qt linux_gcc_64 kit"
qt_prefix="$("$qmake" -query QT_INSTALL_PREFIX)"
qt_plugins="$("$qmake" -query QT_INSTALL_PLUGINS)"
echo "== Qt $("$qmake" -query QT_VERSION) at $qt_prefix"

work="$(mktemp -d "${TMPDIR:-/tmp}/cysec-appimage.XXXXXX")"
# CYSEC_KEEP_WORK=1 keeps the build tree for inspection.
if [ "${CYSEC_KEEP_WORK:-0}" != 1 ]; then
    trap 'rm -rf "$work"' EXIT
fi
tools="${CYSEC_TOOLS_DIR:-$work/tools}"
mkdir -p "$tools/bin"
tools="$(cd "$tools" && pwd)"

# --------------------------------------------------------------------------
# 1. Tools: download to .part, `sha256sum -c` against the pin, then move into
#    place; a cached copy is checked again, never trusted.
# --------------------------------------------------------------------------
echo "== tools (tool-pins.txt)"
for t in "${tools_list[@]}"; do
    url="$(source_of "$t")"
    case "$url" in https://*) ;; *) die "$t has no https source in $pins" ;; esac
    file="$tools/bin/$(basename "$url")"
    digest="$(pin "$t")"
    if [ ! -f "$file" ]; then
        curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$file.part" "$url" || die "cannot download $url"
        (cd "$tools/bin" && printf '%s  %s\n' "$digest" "$(basename "$file").part" | sha256sum -c --strict -) ||
            die "$url does not match the SHA-256 pinned for $t"
        mv "$file.part" "$file"
    fi
    (cd "$tools/bin" && printf '%s  %s\n' "$digest" "$(basename "$file")" | sha256sum -c --strict -) ||
        die "$file does not match the SHA-256 pinned for $t"
    chmod 0755 "$file"
done
# linuxdeploy finds its Qt plugin on PATH. The tools are AppImages; extracting
# them instead of mounting works without FUSE (containers).
export PATH="$tools/bin:$PATH"
export APPIMAGE_EXTRACT_AND_RUN=1

# --------------------------------------------------------------------------
# 2. Engine
# --------------------------------------------------------------------------
echo "== engine $tag (linux/amd64, static)"
engine="$work/cysec-scanner"
(cd "$root" && CGO_ENABLED=0 CC=cc-does-not-exist GOWORK=off GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -X main.version=$tag" -o "$engine" ./cmd/cysec-scanner)

# --------------------------------------------------------------------------
# 3. GUI (gui/CMakeLists.txt stamps its version from `git describe --tags`)
# --------------------------------------------------------------------------
echo "== GUI (Release)"
build="$work/build"
cmake -S "$root/gui" -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$qt_prefix" \
    -DCYSEC_GUI_BUILD_TESTS=OFF
cmake --build "$build" --target cysec-scanner-gui --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-$(nproc)}"
gui_bin="$(find "$build" -type f -name cysec-scanner-gui -perm -u+x | head -n 1)"
[ -n "$gui_bin" ] || die "cysec-scanner-gui was not built"

# --------------------------------------------------------------------------
# 4. AppDir
# --------------------------------------------------------------------------
echo "== AppDir"
appdir="$work/AppDir"
doc="$appdir/usr/share/doc/cysec-scanner"
install -D -m 0755 "$gui_bin" "$appdir/usr/bin/cysec-scanner-gui"
install -D -m 0644 "$here/cysec-scanner.desktop" "$appdir/usr/share/applications/cysec-scanner.desktop"
install -D -m 0644 "$here/cysec-scanner.svg" "$appdir/usr/share/icons/hicolor/scalable/apps/cysec-scanner.svg"
for f in LICENSE NOTICE THIRD_PARTY_NOTICES.md README.md; do
    install -D -m 0644 "$root/$f" "$doc/$f"
done
# Qt is used under the LGPLv3 (THIRD_PARTY_NOTICES.md, "Qt 6"), which
# incorporates the GPLv3: both texts travel with the Qt libraries.
for f in LGPL-3 GPL-3; do
    [ -f "/usr/share/common-licenses/$f" ] || die "/usr/share/common-licenses/$f is missing (base-files)"
    install -m 0644 "/usr/share/common-licenses/$f" "$doc/$f"
done

# --------------------------------------------------------------------------
# 5. Qt runtime. Both QML roots are scanned so every import is deployed.
#    xcb is the plugin's default; Wayland desktops get the Wayland platform
#    plugins this Qt ships, and offscreen runs the start check.
# --------------------------------------------------------------------------
echo "== linuxdeploy --plugin qt"
platform_plugins="libqoffscreen.so"
wayland_found=0
for p in "$qt_plugins"/platforms/libqwayland*.so; do
    [ -e "$p" ] || continue
    platform_plugins="$platform_plugins;$(basename "$p")"
    wayland_found=1
done
[ "$wayland_found" = 1 ] || die "Qt at $qt_prefix has no Wayland platform plugin"
echo "extra platform plugins: $platform_plugins"
QMAKE="$qmake" \
    QML_SOURCES_PATHS="$root/gui/app:$root/gui/src" \
    EXTRA_QT_MODULES="svg;waylandcompositor" \
    EXTRA_PLATFORM_PLUGINS="$platform_plugins" \
    linuxdeploy-x86_64.AppImage --appdir "$appdir" \
    --executable "$appdir/usr/bin/cysec-scanner-gui" \
    --desktop-file "$appdir/usr/share/applications/cysec-scanner.desktop" \
    --icon-file "$appdir/usr/share/icons/hicolor/scalable/apps/cysec-scanner.svg" \
    --plugin qt

# The engine goes in after linuxdeploy: it is static and nothing may patch it.
install -m 0755 "$engine" "$appdir/usr/bin/cysec-scanner"

for need in usr/plugins/platforms/libqxcb.so usr/plugins/platforms/libqoffscreen.so \
    usr/plugins/imageformats/libqsvg.so usr/lib/libQt6Quick.so.6 usr/lib/libQt6Svg.so.6; do
    [ -e "$appdir/$need" ] || die "the AppDir has no $need"
done
ls "$appdir"/usr/plugins/platforms/libqwayland*.so >/dev/null 2>&1 ||
    die "the AppDir has no Wayland platform plugin"

# --------------------------------------------------------------------------
# 6. Gates on the AppDir
# --------------------------------------------------------------------------
echo "== gate: engine version"
got="$("$appdir/usr/bin/cysec-scanner" --version)"
echo "engine --version: $got"
[ "$got" = "$tag" ] || die "the bundled engine reports '$got', want $tag"

echo "== gate: glibc floor GLIBC_$glibc_max"
highest=""
highest_file=""
while IFS= read -r -d '' f; do
    [ "$(head -c 4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
    found="$(objdump -T "$f" 2>/dev/null | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' |
        sort -V | tail -n 1 || true)"
    [ -n "$found" ] || continue
    if [ -z "$highest" ] || [ "$(printf '%s\n%s\n' "$highest" "$found" | sort -V | tail -n 1)" = "$found" ]; then
        highest="$found"
        highest_file="$f"
    fi
done < <(find "$appdir" -type f -print0)
[ -n "$highest" ] || die "no ELF with glibc symbols in the AppDir; the gate is broken"
echo "highest glibc symbol: GLIBC_$highest (${highest_file#"$appdir"/})"
if [ "$(printf '%s\n%s\n' "$highest" "$glibc_max" | sort -V | tail -n 1)" != "$glibc_max" ]; then
    die "${highest_file#"$appdir"/} needs GLIBC_$highest, newer than the GLIBC_$glibc_max floor; build on debian:12"
fi

# --------------------------------------------------------------------------
# 7. AppImage with the pinned runtime (appimagetool would fetch a moving one)
# --------------------------------------------------------------------------
echo "== appimagetool -> $name"
rm -f "$outdir/$name"
ARCH=x86_64 appimagetool-x86_64.AppImage --no-appstream \
    --runtime-file "$tools/bin/runtime-x86_64" "$appdir" "$outdir/$name"
chmod 0755 "$outdir/$name"

# --------------------------------------------------------------------------
# 8. Start check. The GUI has no self-test mode, so it runs offscreen in its
#    own session (setsid: the runtime, AppRun and the GUI share one process
#    group) and must still be alive after 6 s. A root QML that fails to load
#    exits the app (main.cpp); a plugin or import that fails to load shows up
#    in the log. Qt's own lookup is pointed away from the build kit.
# --------------------------------------------------------------------------
echo "== gate: offscreen start"
run="$work/run"
mkdir -p "$run"
log="$work/startup.log"
(cd "$run" && exec env -u QT_PLUGIN_PATH -u QML2_IMPORT_PATH -u QML_IMPORT_PATH -u LD_LIBRARY_PATH \
    -u QT_ROOT_DIR -u QMAKE \
    HOME="$run" TMPDIR="$run" XDG_RUNTIME_DIR="$run" \
    APPIMAGE_EXTRACT_AND_RUN=1 QT_QPA_PLATFORM=offscreen \
    setsid "$outdir/$name" > "$log" 2>&1) &
pid=$!
sleep 6
if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" || true
    cat "$log" >&2
    die "the AppImage exited during startup"
fi
# setsid made $pid the leader of a new process group: stop all of it.
kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
sleep 1
kill -KILL -- "-$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
cat "$log"
if grep -Eiq 'is not installed|cannot load library|could not load the qt platform plugin|could not find the qt platform plugin|module .* not found|error while loading shared libraries' "$log"; then
    die "the AppImage logged a missing module, plugin or library at startup"
fi
echo "startup OK"

# --------------------------------------------------------------------------
# 9. Checksum line
# --------------------------------------------------------------------------
sum="$(cd "$outdir" && sha256sum "$name")"
if [ -f "$sums" ]; then
    awk -v n="$name" '$2 != n' "$sums" > "$sums.tmp"
    mv "$sums.tmp" "$sums"
fi
printf '%s\n' "$sum" >> "$sums"
ls -l "$outdir/$name"
echo "build-appimage: $outdir/$name"
