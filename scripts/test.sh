#!/bin/bash
# 在 macOS runner 上跑单元测试。
# 本地可能没有模拟器，所以这里自动挑选一个可用的 iOS 模拟器，避免写死设备名。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -f "Resources/StoreLogin/sap.wasm" ]; then
  ./scripts/fetch-assets.sh
fi

xcodegen generate

# 取第一个可用的 iOS 模拟器 UUID。用正则提取，避免把设备名当 UUID。
SIM_UUID="$(xcrun simctl list devices available \
  | grep -oE '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}' \
  | head -1)"

if [ -z "$SIM_UUID" ]; then
  echo "没有可用的 iOS 模拟器，跳过单元测试" >&2
  exit 1
fi

echo "使用模拟器：$SIM_UUID"
xcodebuild \
  -project TFRelay.xcodeproj \
  -scheme TFRelayTests \
  -configuration Debug \
  -sdk iphonesimulator \
  -destination "platform=iOS Simulator,id=$SIM_UUID" \
  -derivedDataPath build \
  CODE_SIGNING_ALLOWED=NO \
  test
