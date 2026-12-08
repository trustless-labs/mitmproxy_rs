# mitmproxy-macos

This package contains the following precompiled binaries for macOS:

 - `macos-certificate-truster.app`: A helper app written in Rust to mark the mitmproxy CA as trusted.

The Privacy Guardian network extension, which redirects traffic, is not in this package.
The app that holds it builds it with `.github/scripts/build-macos-redirector.sh`, signs it, and embeds it.

## Redirector Development Setup

The macOS Network System Extension needs to be signed and notarized during development.
The extension's bundle ID is `labs.trustless.agentic-firewall.network-extension`.

- Build the extension with `.github/scripts/build-macos-redirector.sh` in `redirector/`.
- Set `MITMPROXY_MACOS_ACTIVATOR` to the program that turns the extension on (see `redirector/README.md`).
- ⚠️ Bump the network extension version on changes, otherwise existing installations will not be replaced
  on upgrade, see https://github.com/mitmproxy/mitmproxy_rs/pull/227.
