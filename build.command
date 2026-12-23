#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
  echo "hoper requires an Apple Silicon Mac (macOS 14+)." >&2
  exit 1
fi
mkdir -p build
STAGE=$(mktemp -d "$PWD/build/stage.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
APP="$STAGE/hoper.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/Plugins"
cp hoper/Info.plist "$APP/Contents/Info.plist"
iconutil -c icns hoper/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns"
cp hoper/Resources/HoperMenuTemplate{,@2x}.png "$APP/Contents/Resources/"
cp python/hoper_api.py "$APP/Contents/Resources/"
cp -R Plugins/* "$APP/Contents/Resources/Plugins/"
app_sources=()
while IFS= read -r -d '' f; do app_sources+=("$f"); done < <(find hoper -type f -name '*.swift' -print0)
core_sources=()
while IFS= read -r -d '' f; do core_sources+=("$f"); done < <(find hoper/Core hoper/Loaders hoper/CPU hoper/Analysis -type f -name '*.swift' -print0)
core_sources+=(hoper/Services/HopDatabase.swift hoper/Services/PythonScripting.swift hoper/Services/PluginHost.swift)
flags=(-O -swift-version 5 -target arm64-apple-macos14.0)
echo "Building hoper..."
xcrun swiftc "${flags[@]}" -parse-as-library -framework SwiftUI -framework AppKit -framework Combine -framework PDFKit -framework UniformTypeIdentifiers "${app_sources[@]}" -o "$APP/Contents/MacOS/hoper"
echo "Building hoper-cli and hoper-mcp..."
xcrun swiftc "${flags[@]}" "${core_sources[@]}" Tools/CLI/main.swift -o "$APP/Contents/MacOS/hoper-cli"
xcrun swiftc "${flags[@]}" "${core_sources[@]}" Tools/MCP/main.swift -o "$APP/Contents/MacOS/hoper-mcp"
identity="${CODE_SIGN_IDENTITY:--}"
for name in hoper-cli hoper-mcp; do codesign --force --sign "$identity" --identifier "com.local.hoper" "$APP/Contents/MacOS/$name"; done
codesign --force --sign "$identity" --identifier com.local.hoper "$APP"
codesign --verify --deep --strict "$APP"
"$APP/Contents/MacOS/hoper" --self-test
"$APP/Contents/MacOS/hoper-cli" --version
mcp_out=$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | "$APP/Contents/MacOS/hoper-mcp")
printf '%s' "$mcp_out" | grep -q '"tools"'
# Keep the old build output instead of deleting it.
if [[ -e "$PWD/build/hoper.app" ]]; then
  backup=$(mktemp -d "$PWD/build/previous.XXXXXX")
  mv "$PWD/build/hoper.app" "$backup/"
fi
mv "$APP" "$PWD/build/hoper.app"
echo "Built and verified: $PWD/build/hoper.app"
