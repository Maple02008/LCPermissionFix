#!/usr/bin/env bash
# Cross-compiles the injection dylibs on Linux (no macOS runner required).
#   clang (Linux) + iPhoneOS SDK + ld64.lld  ->  arm64 / arm64e Mach-O dylib
#
# Targets:
#   LCPermissionFix.dylib   涓诲簱锛坋ntitlement / usage-string / 瀹瑰櫒 / keychain / framework guard锛?#   LCPermissionProbe.dylib 鎺㈤拡搴擄紙鍙啓鏃ュ織锛屼笉鍋氫换浣?hook锛?set -euo pipefail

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

COMMON_CFLAGS=(
  -isysroot "$SDK" -fobjc-arc -O2 -fvisibility=hidden -I "$ROOT/src"
  -Wall -Wno-unused-function -Wno-unused-variable -Wno-nullability-completeness
  -Wno-cast-function-type -Wno-incompatible-function-pointer-types
  -Wno-incompatible-pointer-types -Wno-strict-prototypes
  -Wno-deprecated-declarations -Wno-objc-method-access
  -Wno-unused-parameter -Wno-format-nonliteral
)

build_slice() {
  local arch="$1" src="$2" out="$3" name="$4"
  shift 4
  "$CLANG" -target "${arch}-apple-ios15.0" \
    "${COMMON_CFLAGS[@]}" \
    -dynamiclib \
    -fuse-ld="$LD64" \
    -Wl,-install_name,"@executable_path/Frameworks/${name}" \
    -Wl,-platform_version,ios,15.0,18.0 \
    -Wl,-undefined,dynamic_lookup \
    "$@" \
    -o "$out" "$src"
}

# build_target <name> <source> <frameworks...>
build_target() {
  local name="$1" src="$2"; shift 2
  local fw=()
  for f in "$@"; do fw+=(-framework "$f"); done
  echo "==> ${name} (${src##*/})"
  build_slice arm64  "$src" "$BUILD/${name}.arm64"  "$name" "${fw[@]}" || return 1
  build_slice arm64e "$src" "$BUILD/${name}.arm64e" "$name" "${fw[@]}" || echo "!! ${name} arm64e slice failed, continuing with arm64 only"
  if [ -f "$BUILD/${name}.arm64e" ] && [ -n "$LIPO" ]; then
    "$LIPO" -create "$BUILD/${name}.arm64" "$BUILD/${name}.arm64e" -output "$OUT/${name}" || cp "$BUILD/${name}.arm64" "$OUT/${name}"
  else
    cp "$BUILD/${name}.arm64" "$OUT/${name}"
  fi
  # dyld 鎷掔粷鍔犺浇娌℃湁 LC_CODE_SIGNATURE 鐨?dylib锛堣繘绋嬩細琚洿鎺?SIGKILL锛岃〃鐜颁负鐐瑰紑灏遍棯閫€锛?  echo "==> ad-hoc signing ${name}"
  python3 "$ROOT/scripts/adhoc_sign.py" "$OUT/${name}" || echo "!! ad-hoc signing of ${name} failed"
  python3 "$ROOT/scripts/adhoc_sign.py" --verify "$OUT/${name}" || true
}

build_target LCPermissionFix.dylib   "$ROOT/src/LCPermissionFix.m" Foundation UIKit Security CoreFoundation
build_target LCPermissionProbe.dylib "$ROOT/src/LCProbe.m"         Foundation CoreFoundation
build_target NEMusicFix.dylib        "$ROOT/src/NEMusicFix.m"      Foundation UIKit Security CoreFoundation
build_target NESiriFix.dylib         "$ROOT/src/NESiriFix.m"       Foundation CoreFoundation Security
build_target SiriEntitlementFix.dylib "$ROOT/src/SiriEntitlementFix.m" Foundation CoreFoundation Security

echo "==> result"
for f in LCPermissionFix.dylib LCPermissionProbe.dylib NEMusicFix.dylib; do
  file "$OUT/$f" || true
  if [ -n "$LIPO" ]; then "$LIPO" -info "$OUT/$f" || true; fi
done
du -h "$OUT"/*.dylib || true
( cd "$OUT" && rm -f LCPermissionFix.zip && zip -9 LCPermissionFix.zip LCPermissionFix.dylib LCPermissionProbe.dylib NEMusicFix.dylib )
ls -l "$OUT"
