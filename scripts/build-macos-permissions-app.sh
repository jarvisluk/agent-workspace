#!/usr/bin/env bash
set -euo pipefail

# Builds, wraps, and signs AgentWorkspacePermissions.app with a stable Developer ID
# so macOS TCC anchors grants on identifier + subject.OU instead of cdhash.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG_DIR="$ROOT_DIR/macos/PermissionDragGuide"
OUT_DIR="${OUT_DIR:-$HOME/.local/bin}"
BUNDLE_ID="${BUNDLE_ID:-dev.agent-workspace-mcp.server}"
APP_NAME="AgentWorkspacePermissions.app"
APP_DIR="$OUT_DIR/$APP_NAME"
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-Developer ID Application: Jarvis Lu (9SK9K2BH23)}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: build-macos-permissions-app.sh must be run on macOS." >&2
  exit 1
fi

echo "==> Building AgentWorkspacePermissions (release)..."
swift build --package-path "$PKG_DIR" -c release

BIN_SRC="$PKG_DIR/.build/release/AgentWorkspacePermissions"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$BIN_SRC" "$APP_DIR/Contents/MacOS/AgentWorkspacePermissions"
chmod +x "$APP_DIR/Contents/MacOS/AgentWorkspacePermissions"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>AgentWorkspacePermissions</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Agent Workspace Permissions</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSUIElement</key>
  <true/>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
</dict>
</plist>
EOF

echo "==> Signing $APP_DIR with '$CODESIGN_IDENTITY'..."
codesign --force --options runtime --timestamp \
  --identifier "$BUNDLE_ID" \
  --sign "$CODESIGN_IDENTITY" \
  "$APP_DIR"

echo "==> Verifying designated requirement..."
codesign -d -r- "$APP_DIR"
echo "Done: $APP_DIR"
