#!/usr/bin/env bash
# Builds the network extension, unsigned. The app that holds the extension signs it with its own
# Developer ID and provisioning profile, and embeds it in Contents/Library/SystemExtensions.

set -eou pipefail

extension=labs.trustless.agentic-firewall.network-extension.systemextension

xcodebuild \
  -project macos-redirector.xcodeproj \
  -target network-extension \
  -configuration Release \
  SYMROOT="$PWD/build" \
  CODE_SIGNING_ALLOWED=NO \
  build

mkdir -p dist
tar --create --file "./dist/$extension.tar" --cd "./build/Release" "$extension"
