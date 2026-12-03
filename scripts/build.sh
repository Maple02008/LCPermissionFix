#!/usr/bin/env bash
# Builds LCPermissionFix.dylib (arm64 + arm64e) against the iPhoneOS SDK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun -f clang)"
OUT="$ROOT/out"
BUILD="$ROOT/build"
mkdir -p "$OUT" "$BUILD"

echo "SDK  : $SDK"
echo "clang: $CLANG"

COMMON=(
  -isysroot "$SDK"
  -fobjc-arc
  -O2
  -fvisibility=hidden
  -I "$ROOT/src"
  -Wall
  -Wno-unused-function
  -Wno-unused-variable
  -Wno-nullability-completeness
  -Wno-cast-function-type
  -Wno-incompatible-function-pointer-types
  -Wno-incompatible-pointer-types
  -Wno-strict-prototypes
  -Wno-deprecated-declarations
  -Wno-objc-method-access
)

for ARCH in arm64 arm64e; do
  echo "==> compiling $ARCH"
  "$CLANG" -target "${ARCH}-apple-ios15.0" \
    "${COMMON[@]}" \
    -dynamiclib \
    -framework Foundation \
    -framework UIKit \
    -framework Security \
    -framework CoreFoundation \
    -install_name "@executable_path/Frameworks/LCPermissionFix.dylib" \
    -o "$BUILD/LCPermissionFix.$ARCH" \
    "$ROOT/src/LCPermissionFix.m"
done

lipo -create "$BUILD/LCPermissionFix.arm64" "$BUILD/LCPermissionFix.arm64e" \
  -output "$OUT/LCPermissionFix.dylib"

codesign --force --sign - "$OUT/LCPermissionFix.dylib" || true

file "$OUT/LCPermissionFix.dylib"
lipo -info "$OUT/LCPermissionFix.dylib"
otool -L "$OUT/LCPermissionFix.dylib" || true
echo "OK -> $OUT/LCPermissionFix.dylib"
