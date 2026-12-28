#!/usr/bin/env bash
#
# Sets up a complete BB10 cross-build toolchain for Tunnel in $BB10TOOL_DIR
# (default: ~/bb10tool), outside the repository so the QML prebuild checks do
# not walk the toolchain headers.
#
# Produced layout:
#   $BB10TOOL_DIR/bbndk/         BlackBerry 10.3.1.995 NDK (qmake/qcc/Cascades,
#                                blackberry-nativepackager, target sysroot)
#   $BB10TOOL_DIR/root/          BerryCore GCC 9.3.0 QNX8 toolchain
#   $BB10TOOL_DIR/bbnet-stage/   static OpenSSL 3.5.8 built from deps/openssl
#   $BB10TOOL_DIR/env.sh         environment for Tunnel/{engine,daemon}/build.sh cross
#
# Downloads are pinned by sha256. The repository's deps/openssl submodule must
# be checked out before running this.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOL="${BB10TOOL_DIR:-$HOME/bb10tool}"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/tunnel-bb10"

BBNDK_SDK_URL="${BBNDK_SDK_URL:-https://github.com/seeschwein/bbndk-starter-kit/releases/download/v0.1.0/bbndk-sdk-10.3.1.995.tar.zst}"
BBNDK_SDK_SHA256="${BBNDK_SDK_SHA256:-ab96da275126142ce5ebd45513a41ba61612dc43cf94315a7b989012846ccbf8}"

GCC_URL="${GCC_URL:-https://media.githubusercontent.com/media/sw7ft/BerryCore/main/toolchain/gcc-9.3.0-qnx8.tar.gz}"
GCC_SHA256="${GCC_SHA256:-f8066a09cf285828a6d7a8358e6c6b381d72cfedbfcfe8c784bfcad1bf9fdada}"

log() { printf '== %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

for cmd in curl tar sha256sum zstd perl make; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing required command: $cmd"
done

fetch() {
    local url="$1" sha="$2" dest="$3"
    if [ -f "$dest" ] && [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ]; then
        log "cached $(basename "$dest")"
        return 0
    fi
    log "downloading $(basename "$dest")"
    mkdir -p "$(dirname "$dest")"
    curl -fsSL --retry 3 --retry-delay 2 -o "$dest.tmp" "$url"
    if [ "$(sha256sum "$dest.tmp" | cut -d' ' -f1)" != "$sha" ]; then
        rm -f "$dest.tmp"
        die "sha256 mismatch for $(basename "$dest")"
    fi
    mv "$dest.tmp" "$dest"
}

log "toolchain directory: $TOOL"
mkdir -p "$TOOL"

SDK_ARCHIVE="$CACHE_DIR/bbndk-sdk-10.3.1.995.tar.zst"
GCC_ARCHIVE="$CACHE_DIR/gcc-9.3.0-qnx8.tar.gz"
fetch "$BBNDK_SDK_URL" "$BBNDK_SDK_SHA256" "$SDK_ARCHIVE"
fetch "$GCC_URL" "$GCC_SHA256" "$GCC_ARCHIVE"

log "unpacking BB10 NDK"
rm -rf "$TOOL/bbndk" "$TOOL/root" "$TOOL/bbnet-stage"
mkdir -p "$TOOL/bbndk" "$TOOL/root"
tar --use-compress-program=zstd -xf "$SDK_ARCHIVE" -C "$TOOL/bbndk"

log "unpacking BerryCore GCC 9.3 toolchain"
tar xzf "$GCC_ARCHIVE" -C "$TOOL/root"

# The SDK archive is laid out flat while the NDK tools expect the classic
# bbndk/ tree and a target-override merge (the same fixes as the author's
# local setup).
log "wiring NDK layout (symlinks + target-override)"
(
    cd "$TOOL/bbndk"
    mkdir -p target_10_3_1_995 host_10_3_1_12/linux
    ln -sfn ../target_10_3_1_995_qnx6 target_10_3_1_995/qnx6
    ln -sfn ../../host_10_3_1_12_linux_x86 host_10_3_1_12/linux/x86
    rm -rf target_10_3_1_995_qnx6/usr/lib
    ln -sfn ../armle-v7/usr/lib target_10_3_1_995_qnx6/usr/lib
    cp -a target_10_3_1_995_target-override/. target_10_3_1_995_qnx6/
)

log "writing $TOOL/env.sh"
cat > "$TOOL/env.sh" <<'EOF'
#!/bin/sh
# BB10 cross-build environment for this checkout (generated local toolchain under $BB10TOOL_DIR).

_bb10_self="${BASH_SOURCE:-$0}"
BB10TOOL="$(CDPATH= cd -- "$(dirname -- "$_bb10_self")" && pwd)"
unset _bb10_self

export GCC_VER="9.3.0"

export BBNDK_ROOT="$BB10TOOL/bbndk"
export BBNDK_TARGET="$BBNDK_ROOT/target_10_3_1_995/qnx6"
export BBNDK_HOST="$BBNDK_ROOT/host_10_3_1_12/linux/x86"
export BBNDK_ABI="arm-unknown-nto-qnx8.0.0eabi"

HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_ARCH="$(uname -m)"
export HOST_SYSTEM="${HOST_ARCH}-${HOST_OS}"
export HOST_CPU_COUNT="4"

case "$HOST_ARCH" in
x86) HOST_LIBNAME="lib" ;;
x86_64) HOST_LIBNAME="lib64" ;;
*) HOST_LIBNAME="lib" ;;
esac
export HOST_LIBNAME

# BerryCore GCC 9.3 toolchain root.
GCC_ROOT="$BB10TOOL/root/gcc-9.3.0-berrycore"
export QNX_TARGET="$GCC_ROOT"
export QNX_HOST="$GCC_ROOT/x86_64-linux"
export QNX_INC="$QNX_TARGET/include"
export QNX_ARCH="armle-v7"
export QNX_ABI="arm-blackberry-qnx8eabi"

export QNX_BIN="$QNX_TARGET/bin"
export QNX_PREBUILT="$QNX_TARGET/$QNX_ABI"
export QNX_PREBUILT_BIN="$QNX_HOST/$QNX_ABI/bin"
export QNX_PREBUILT_LIBEXEC="$QNX_HOST/$QNX_ABI/$HOST_LIBNAME"
export QNX_PREBUILT_GCCLIB="$QNX_PREBUILT_LIBEXEC/gcc/$QNX_ABI/$GCC_VER"

export PATH="$QNX_BIN:$QNX_PREBUILT_BIN:$BBNDK_HOST/usr/bin:$PATH"
export LD_LIBRARY_PATH="$QNX_PREBUILT_LIBEXEC:$BBNDK_HOST/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
unset PYTHONPATH
EOF
chmod +x "$TOOL/env.sh"

[ -x "$TOOL/root/gcc-9.3.0-berrycore/bin/arm-blackberry-qnx8eabi-gcc" ] \
    || die "BerryCore gcc missing after unpack"
[ -x "$TOOL/bbndk/host_10_3_1_12/linux/x86/usr/bin/qmake" ] \
    || die "NDK qmake missing after unpack"

OPENSSL_SRC="$REPO_ROOT/deps/openssl"
[ -f "$OPENSSL_SRC/Configure" ] \
    || die "deps/openssl is not checked out (run: git submodule update --init --depth 1 deps/openssl)"

log "building static OpenSSL 3.5 for BB10/QNX (into $TOOL/bbnet-stage)"
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT
cp -a "$OPENSSL_SRC/." "$BUILD_DIR/src"
(
    # shellcheck disable=SC1091
    . "$TOOL/env.sh"
    cd "$BUILD_DIR/src"
    # Same configuration the project has been building and running on BB10:
    # ARMv4 Linux target, pure C (no-asm, no runtime CPU probing), static libs.
    CC=arm-blackberry-qnx8eabi-gcc \
    AR=arm-blackberry-qnx8eabi-ar \
    RANLIB=arm-blackberry-qnx8eabi-ranlib \
    ./Configure linux-armv4 \
        --prefix="$TOOL/bbnet-stage" --libdir=lib \
        no-shared no-tests no-apps no-autoload-config no-dso no-module \
        no-asm no-async no-engine no-legacy no-quic \
        -DOPENSSL_NO_SECURE_MEMORY -DNO_SYSLOG -fPIC
    make -j"$(nproc)" build_libs
    make install_dev
)

[ -f "$TOOL/bbnet-stage/lib/libcrypto.a" ] && [ -f "$TOOL/bbnet-stage/lib/libssl.a" ] \
    || die "OpenSSL build did not produce static libs"

touch "$TOOL/.complete"
log "toolchain ready: $TOOL"
