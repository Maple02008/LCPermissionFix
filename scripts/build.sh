#!/usr/bin/env bash
# Builds the injection dylibs (arm64 + arm64e) against the iPhoneOS SDK, then
# ad-hoc signs them. Run on macOS with Xcode installed.
#   out/LCPermissionFix.dylib    main shim
#   out/LCPermissionProbe.dylib  probe only (no hooks)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun -f clang)"
OUT="$ROOT/out"; BUILD="$ROOT/build"
mkdir -p "$OUT" "$BUILD"

echo "SDK  : $SDK"
echo "clang: $CLANG"

COMMON=(
  -isysroot "$SDK" -fobjc-arc -O2 -fvisibility=hidden -I "$ROOT/src"
  -Wall -Wno-unused-function -Wno-unused-variable -Wno-nullability-completeness
  -Wno-cast-function-type -Wno-incompatible-function-pointer-types
  -Wno-incompatible-pointer-types -Wno-strict-prototypes
  -Wno-deprecated-declarations -Wno-objc-method-access
  -Wno-unused-parameter -Wno-format-nonliteral
)

# build_target <name> <source> <frameworks...>
build_target() {
  local name="$1" src="$2"; shift 2
  local fw=()
  for f in "$@"; do fw+=(-framework "$f"); done
  for ARCH in arm64 arm64e; do
    echo "==> $name $ARCH"
    "$CLANG" -target "${ARCH}-apple-ios15.0" \
      "${COMMON[@]}" \
      -dynamiclib \
      "${fw[@]}" \
      -install_name "@executable_path/Frameworks/${name}" \
      -o "$BUILD/${name}.$ARCH" \
      "$src"
  done
  lipo -create "$BUILD/${name}.arm64" "$BUILD/${name}.arm64e" -output "$OUT/${name}"
  codesign --force --sign - "$OUT/${name}" || echo "!! ad-hoc signing failed for $name"
}

build_target LCPermissionFix.dylib   "$ROOT/src/LCPermissionFix.m" Foundation UIKit Security CoreFoundation
build_target LCPermissionProbe.dylib "$ROOT/src/LCProbe.m"         Foundation CoreFoundation
build_target NEMusicFix.dylib        "$ROOT/src/NEMusicFix.m"      Foundation UIKit Security CoreFoundation
build_target NESiriFix.dylib         "$ROOT/src/NESiriFix.m"       Foundation CoreFoundation Security
build_target SiriEntitlementFix.dylib "$ROOT/src/SiriEntitlementFix.m" Foundation CoreFoundation Security

for f in LCPermissionFix.dylib LCPermissionProbe.dylib NEMusicFix.dylib; do
  file "$OUT/$f"
  lipo -info "$OUT/$f"
  codesign -dv "$OUT/$f" 2>&1 | head -3 || true
done
( cd "$OUT" && rm -f LCPermissionFix.zip && zip -9 LCPermissionFix.zip LCPermissionFix.dylib LCPermissionProbe.dylib NEMusicFix.dylib )
echo "OK -> $OUT"
