#!/bin/bash
# 构建未签名 IPA。产物放 dist/，同时输出 SHA-256 与包内容核验结果。
# 用法：./scripts/build-ipa.sh [Debug|Release]
set -euo pipefail

CONFIGURATION="${1:-Release}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DIST="$ROOT/dist"
BUILD="$ROOT/build"
rm -rf "$DIST"
mkdir -p "$DIST"

echo "== 运行资源 =="
if [ ! -f "Resources/StoreLogin/sap.wasm" ] || [ ! -f "Resources/StartupWeb/index.html" ]; then
  ./scripts/fetch-assets.sh
fi

echo "== 生成工程 =="
if command -v xcodegen >/dev/null 2>&1; then
  xcodegen generate
else
  echo "缺少 xcodegen" >&2
  exit 1
fi

echo "== 构建 $CONFIGURATION (iphoneos, 未签名) =="
xcodebuild \
  -project TFRelay.xcodeproj \
  -scheme TFRelay \
  -configuration "$CONFIGURATION" \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$BUILD" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  ONLY_ACTIVE_ARCH=NO \
  build

APP="$BUILD/Build/Products/$CONFIGURATION-iphoneos/TFRelay.app"
if [ ! -d "$APP" ]; then
  echo "未找到 App 产物：$APP" >&2
  exit 1
fi

echo "== 核验关键资源 =="
PLIST="$APP/Info.plist"
plutil -extract CFBundleIdentifier raw "$PLIST"
plutil -extract CFBundleShortVersionString raw "$PLIST"
plutil -extract MinimumOSVersion raw "$PLIST"
test -f "$APP/StoreLogin/sap.wasm" || { echo "缺少 sap.wasm" >&2; exit 1; }
test -f "$APP/StoreLogin/unicorn_x86.js" || { echo "缺少 unicorn_x86.js" >&2; exit 1; }
test -f "$APP/TFRelay" || { echo "缺少主二进制" >&2; exit 1; }
file "$APP/TFRelay"

echo "== 打包 IPA =="
STAGE="$(mktemp -d)"
mkdir -p "$STAGE/Payload"
cp -R "$APP" "$STAGE/Payload/"
# 仓库占位文件不该进包：XcodeGen 按 folder 引用资源，会把它们一并带上。
find "$STAGE/Payload" -name ".gitkeep" -delete
find "$STAGE/Payload" -name ".DS_Store" -delete
# -X 去掉扩展属性；iOS 侧载不依赖它们。
(cd "$STAGE" && zip -qry -X "$DIST/TFRelay.ipa" Payload)
rm -rf "$STAGE"

echo "== 产物 =="
ls -lh "$DIST/TFRelay.ipa"
shasum -a 256 "$DIST/TFRelay.ipa" | tee "$DIST/TFRelay.ipa.sha256"

echo "== 包内清单抽检 =="
if unzip -l "$DIST/TFRelay.ipa" | grep -qE "\.gitkeep|\.DS_Store"; then
  echo "包内残留占位文件" >&2
  exit 1
fi
unzip -l "$DIST/TFRelay.ipa" | grep -E "Payload/TFRelay.app/(TFRelay$|Info.plist|StoreLogin/sap.wasm)" || true

echo "完成：$DIST/TFRelay.ipa"