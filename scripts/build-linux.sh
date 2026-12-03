#!/usr/bin/env bash
# Cross-compiles LCPermissionFix.dylib on Linux (no macOS runner required).
#   clang (Linux) + iPhoneOS SDK + ld64.lld  ->  arm64 / arm64e Mach-O dylib
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/out"; BUILD="$ROOT/build"
mkdir -p "$OUT" "$BUILD"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null; then SUDO="sudo"; fi

echo "==> installing toolchain"
$SUDO apt-get update -qq
$SUDO apt-get install -y -qq clang lld llvm git zip curl ca-certificates >/dev/null

# pick the newest LLVM that ships ld64.lld + llvm-lipo
LLVM_BIN=""
for v in "" "-19" "-18" "-17" "-16"; do
  for base in /usr/lib/llvm$v/bin /usr/bin; do
    if [ -x "$base/ld64.lld" ] || [ -x "$base/ld64.lld$v" ]; then
      LLVM_BIN="$base"; break 2
    fi
  done
done
[ -n "$LLVM_BIN" ] || { echo "no ld64.lld found"; ls /usr/lib/llvm*/bin | head -50; exit 1; }

LD64="$LLVM_BIN/ld64.lld"; [ -x "$LD64" ] || LD64="$LLVM_BIN/ld64.lld${LLVM_BIN##*/llvm}"
LIPO="$LLVM_BIN/llvm-lipo"; [ -x "$LIPO" ] || LIPO="$(command -v llvm-lipo || command -v llvm-lipo-18 || true)"
CLANG="$(command -v clang)"

echo "clang : $CLANG ($($CLANG --version | head -1))"
echo "ld64  : $LD64"
echo "lipo  : $LIPO"

if [ -n "${IOS_SDK:-}" ] && [ -d "${IOS_SDK:-/nonexistent}" ]; then
  SDK="$IOS_SDK"
else
  echo "==> fetching iPhoneOS SDK (theos/sdks)"
  if [ ! -d "$ROOT/.sdk/sdks/.git" ]; then
    rm -rf "$ROOT/.sdk"; mkdir -p "$ROOT/.sdk"
    git clone --depth 1 https://github.com/theos/sdks "$ROOT/.sdk/sdks"
  fi
  SDK="$(ls -d "$ROOT"/.sdk/sdks/iPhoneOS*.sdk 2>/dev/null | sort -V | tail -1)"
fi
[ -d "$SDK" ] || { echo "no iPhoneOS SDK"; exit 1; }
echo "SDK   : $SDK"

build_arch() {
  local arch="$1" out="$2"
  echo "==> $arch"
  "$CLANG" -target "${arch}-apple-ios15.0" \
    -isysroot "$SDK" \
    -fobjc-arc -O2 -fvisibility=hidden \
    -I "$ROOT/src" \
    -Wall -Wno-unused-function -Wno-unused-variable -Wno-nullability-completeness \
    -Wno-cast-function-type -Wno-incompatible-function-pointer-types \
    -Wno-incompatible-pointer-types -Wno-strict-prototypes \
    -Wno-deprecated-declarations -Wno-objc-method-access \
    -dynamiclib \
    -fuse-ld="$LD64" \
    -Wl,-install_name,@executable_path/Frameworks/LCPermissionFix.dylib \
    -Wl,-platform_version,ios,15.0,18.0 \
    -Wl,-undefined,dynamic_lookup \
    -framework Foundation -framework UIKit -framework Security -framework CoreFoundation \
    -o "$out" "$ROOT/src/LCPermissionFix.m"
}

build_arch arm64  "$BUILD/LCPermissionFix.arm64"
build_arch arm64e "$BUILD/LCPermissionFix.arm64e" || echo "!! arm64e slice failed, continuing with arm64 only"

if [ -f "$BUILD/LCPermissionFix.arm64e" ] && [ -n "$LIPO" ]; then
  "$LIPO" -create "$BUILD/LCPermissionFix.arm64" "$BUILD/LCPermissionFix.arm64e" -output "$OUT/LCPermissionFix.dylib"
else
  cp "$BUILD/LCPermissionFix.arm64" "$OUT/LCPermissionFix.dylib"
fi

echo "==> result"
file "$OUT/LCPermissionFix.dylib" || true
if [ -n "$LIPO" ]; then "$LIPO" -info "$OUT/LCPermissionFix.dylib" || true; fi
cd "$OUT" && rm -f LCPermissionFix.zip && zip -9 LCPermissionFix.zip LCPermissionFix.dylib
ls -l "$OUT"
