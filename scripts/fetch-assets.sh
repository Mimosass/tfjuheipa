#!/bin/bash
# 取回脚本运行资源：sap.wasm / unicorn_x86.js / wasm_exec.js / 登录桥接脚本 / 启动动画。
#
# 这些资源原属于 Scripting 包（.scripting 是 ZIP），单 sap.wasm 就 53 MB。
# 为了不把 53 MB 二进制塞进 Git 历史，这里按固定上游提交下载并做 SHA-256 校验，
# 保证每次构建拿到的资源完全一致。
#
# 用法：./scripts/fetch-assets.sh
set -euo pipefail

# 上游固定提交（改动必须显式升级，不追随 main）。
UPSTREAM_OWNER="ScriptingApp"
UPSTREAM_REPO="Community-Scripts"
UPSTREAM_REF="ffd66686ae2707c3b4431511249f3bbd772f0d0a"
UPSTREAM_FILE="TestFlight%E9%AD%94%E6%B3%95%E6%94%BB%E5%87%BB.scripting"

# 关键资源摘要：sap.wasm 一旦变化必须人工确认来源。
SAP_SHA256="d5cedb84045079836df67f4708572068a4bd79ddc9b6fff46173d169ad8d43c9"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

STORE_LOGIN="Resources/StoreLogin"
STARTUP_WEB="Resources/StartupWeb"

if [ -f "$STORE_LOGIN/sap.wasm" ] && [ -f "$STARTUP_WEB/index.html" ]; then
  echo "资源已存在，校验后跳过下载"
  ACTUAL="$(shasum -a 256 "$STORE_LOGIN/sap.wasm" | awk '{print $1}')"
  if [ "$ACTUAL" != "$SAP_SHA256" ]; then
    echo "sap.wasm 摘要不匹配：$ACTUAL" >&2
    exit 1
  fi
  echo "sap.wasm SHA-256 校验通过"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 本地包优先：支持显式传入 TF_SCRIPTING_PACKAGE，或自动查找仓库同级目录的 .scripting。
LOCAL_PACKAGE="${TF_SCRIPTING_PACKAGE:-}"
if [ -z "$LOCAL_PACKAGE" ]; then
  for candidate in \
    "$ROOT/TestFlight魔法攻击.scripting" \
    "$ROOT/../TestFlight魔法攻击.scripting" \
    "$ROOT/../tf_magic.scripting"; do
    if [ -f "$candidate" ]; then LOCAL_PACKAGE="$candidate"; break; fi
  done
fi

if [ -n "$LOCAL_PACKAGE" ] && [ -f "$LOCAL_PACKAGE" ]; then
  echo "使用本地脚本包：$LOCAL_PACKAGE"
  cp "$LOCAL_PACKAGE" "$TMP/package.scripting"
fi

URLS=(
  "https://raw.githubusercontent.com/$UPSTREAM_OWNER/$UPSTREAM_REPO/$UPSTREAM_REF/$UPSTREAM_FILE"
  "https://cdn.jsdelivr.net/gh/$UPSTREAM_OWNER/$UPSTREAM_REPO@$UPSTREAM_REF/$UPSTREAM_FILE"
)

download() {
  local url="$1"
  echo "下载：$url"
  curl -fSL --retry 5 --retry-delay 2 --retry-all-errors --max-time 900 -o "$TMP/package.scripting" "$url"
}

ok=0
if [ -f "$TMP/package.scripting" ]; then
  ok=1
fi
for url in "${URLS[@]}"; do
  if [ "$ok" = "1" ]; then break; fi
  if download "$url"; then ok=1; break; fi
  echo "该地址失败，尝试下一个" >&2
done
if [ "$ok" != "1" ]; then
  echo "资源下载失败：请检查网络（GitHub 直连或 jsDelivr）" >&2
  exit 1
fi

echo "解包 .scripting（ZIP）"
mkdir -p "$TMP/out"
ditto -x -k "$TMP/package.scripting" "$TMP/out"

mkdir -p "$STORE_LOGIN" "$STARTUP_WEB"
cp -R "$TMP/out/assets/store-login/." "$STORE_LOGIN/"
cp -R "$TMP/out/assets/startup-web/." "$STARTUP_WEB/"

ACTUAL="$(shasum -a 256 "$STORE_LOGIN/sap.wasm" | awk '{print $1}')"
if [ "$ACTUAL" != "$SAP_SHA256" ]; then
  echo "sap.wasm 摘要不匹配：$ACTUAL" >&2
  exit 1
fi

echo "资源就位："
ls -lh "$STORE_LOGIN" | head -12
echo "sap.wasm SHA-256 校验通过"