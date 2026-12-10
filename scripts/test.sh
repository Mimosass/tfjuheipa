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

# 取第一个可用的 iPhone 模拟器 UUID；没有则取第一个可用模拟器。
SIM_UUID="$(xcrun simctl list devices available \
  | awk '/iPhone/{print $1; exit}' \
  | sed 's/(.*//')"

if [ -z "$SIM_UUID" ]; then
  SIM_UUID="$(xcrun simctl list devices available \
    | awk 'NR>2 && $1 != "" {print $1; exit}' \
    | sed 's/(.*//')"
fi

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
