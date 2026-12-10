#!/bin/bash
# 产物深度核验：确认这次构建真的带上了该带的东西，且没有多余内容。
#
# 与 build-ipa.sh 的「抽检」不同：这里逐项核对目标要求——
# 架构、最低系统、依赖框架、液态玻璃符号、登录资源、签名状态。
#
# 用法：./scripts/verify-ipa.sh [IPA 路径]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IPA="${1:-$ROOT/dist/TFRelay.ipa}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

[ -f "$IPA" ] || { echo "找不到 $IPA" >&2; exit 1; }

failures=0
check() {
  local name="$1" ok="$2"
  local detail="${3-}"
  local suffix=""
  if [ -n "$detail" ]; then
    suffix=" [$detail]"
  fi
  if [ "$ok" = "yes" ]; then
    printf '  PASS  %s%s\n' "$name" "$suffix"
  else
    printf '  FAIL  %s%s\n' "$name" "$suffix"
    failures=$((failures + 1))
  fi
}

echo "核验 $IPA"
echo ""
unzip -q -o "$IPA" -d "$WORK" "Payload/TFRelay.app/Info.plist" \
  "Payload/TFRelay.app/TFRelay" "Payload/TFRelay.app/StoreLogin/*" 2>/dev/null || true

APP="$WORK/Payload/TFRelay.app"
BIN="$APP/TFRelay"
PLIST="$APP/Info.plist"

[ -f "$BIN" ] || { echo "包内没有主二进制" >&2; exit 1; }
[ -f "$PLIST" ] || { echo "包内没有 Info.plist" >&2; exit 1; }

echo "一、应用元数据"
id="$(plutil -extract CFBundleIdentifier raw "$PLIST" 2>/dev/null || echo '')"
check "bundle id" "$([ "$id" = "com.zhengkuo.tfrelay" ] && echo yes || echo no)" "$id"

minos="$(plutil -extract MinimumOSVersion raw "$PLIST" 2>/dev/null || echo '')"
check "最低系统 iOS 26.0" "$([ "$minos" = "26.0" ] && echo yes || echo no)" "$minos"

exe="$(plutil -extract CFBundleExecutable raw "$PLIST" 2>/dev/null || echo '')"
check "CFBundleExecutable 与二进制同名" "$([ "$exe" = "TFRelay" ] && echo yes || echo no)" "$exe"

check "声明 Bonjour 服务" \
  "$(plutil -extract NSBonjourServices raw "$PLIST" >/dev/null 2>&1 && echo yes || echo no)"
check "声明本地网络用途" \
  "$(plutil -extract NSLocalNetworkUsageDescription raw "$PLIST" >/dev/null 2>&1 && echo yes || echo no)"

echo ""
echo "二、可执行文件"
arch="$(file -b "$BIN")"
check "arm64" "$(echo "$arch" | grep -q 'arm64' && echo yes || echo no)" "$arch"

for fw in SwiftUI WebKit CryptoKit Network Security; do
  check "链接 $fw" \
    "$(otool -L "$BIN" 2>/dev/null | grep -q "$fw.framework" && echo yes || echo no)"
done

# 未签名是预期结果：产物供 SideStore/AltStore 自签。
if codesign -dv "$APP" >/dev/null 2>&1; then
  check "未签名（供自签）" no "包已带签名，侧载工具可能拒绝覆盖"
else
  check "未签名（供自签）" yes
fi

echo ""
echo "三、液态玻璃（目标核心要求）"
python3 - "$BIN" <<'PY'
import sys
data = open(sys.argv[1], 'rb').read()
required = [
    (b'glassEffect', 'glassEffect 修饰符'),
    (b'GlassEffectContainer', 'GlassEffectContainer 容器'),
    (b'glassEffectID', 'glassEffectID 形变过渡'),
]
failures = 0
for symbol, label in required:
    count = data.count(symbol)
    ok = count > 0
    print(f"  {'PASS' if ok else 'FAIL'}  {label}（{count} 次）")
    if not ok:
        failures += 1
sys.exit(1 if failures else 0)
PY
[ $? -eq 0 ] || failures=$((failures + 1))

echo ""
echo "四、登录运行时资源"
for name in sap.wasm unicorn_x86.js wasm_exec.js bridge.mjs crypto-api.mjs crypto-worker.js; do
  if [ -f "$APP/StoreLogin/$name" ]; then
    size="$(stat -f%z "$APP/StoreLogin/$name" 2>/dev/null || echo 0)"
    check "$name" "$([ "$size" -gt 0 ] && echo yes || echo no)" "$size 字节"
  else
    check "$name" no "缺失"
  fi
done

wasm="$APP/StoreLogin/sap.wasm"
if [ -f "$wasm" ]; then
  magic="$(python3 -c "
data = open('$wasm','rb').read(4)
print('wasm' if data == b'\x00asm' else 'bad')
" 2>/dev/null)"
  check "sap.wasm 魔数有效" "$([ "$magic" = "wasm" ] && echo yes || echo no)"
fi

echo ""
echo "五、包内洁净度"
listing="$(unzip -l "$IPA")"
check "无 .gitkeep" "$(echo "$listing" | grep -q '\.gitkeep' && echo no || echo yes)"
check "无 .DS_Store" "$(echo "$listing" | grep -q '\.DS_Store' && echo no || echo yes)"

echo ""
if [ "$failures" -eq 0 ]; then
  echo "全部通过。"
  echo ""
  echo "注意：本核验只证明产物内容正确，不能替代真机验证——"
  echo "  · 设备是否接受隧道 PSK identity"
  echo "  · 镜像服务是否要求 TLS"
  echo "  · WKWebView 是否把 127.0.0.1 当安全上下文"
  exit 0
fi
echo "$failures 项失败"
exit 1
