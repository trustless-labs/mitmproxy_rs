# Privacy Guardian network extension for macOS

- `network-extension`: The network extension that redirects traffic.
- `ipc`: Inter-process protobuf communication between proxy (Rust) and redirector (Swift).

The extension's bundle ID is `labs.trustless.agentic-firewall.network-extension`.
It lives inside the app that installs it, in `Contents/Library/SystemExtensions`. There is no separate host app.

## High-Level Overview

When starting transparent interception on macOS, the following things happen:

1. mitmproxy-rs' `start_local_redirector` reads `MITMPROXY_MACOS_ACTIVATOR`, the program that turns on the extension.
   It is an error when the variable is not set or names no file.
2. mitmproxy-rs opens a unix socket listener.
3. mitmproxy-rs starts the activator, passing the unix socket path as its only argument.
4. The activator, which must run as the main executable of the app that holds the extension, asks macOS to activate
   the system extension. Then it saves a transparent proxy configuration whose `providerBundleIdentifier` is the
   extension's bundle ID, whose `serverAddress` is the unix socket path and whose `localizedDescription` is
   "Privacy Guardian", the name that System Settings shows. It starts the configuration and exits with status 0.
   A status other than 0 stops the start, and mitmproxy-rs logs what the activator printed.
5. As a result the network extension is started by the OS. It immediately opens a unix socket to mitmproxy-rs acting as a control channel.
6. mitmproxy-rs will pass the intercept spec (describing which apps to intercept) to the network extension.
7. The network extension receives all new TCP/UDP flows on the system.
   If the intercept spec matches, it intercepts the connection, opens a new unix socket to mitmproxy-rs and copies over all message contents.
   Using a separate unix socket per flow ensure that each connection has its own dedicated buffers + backpressure.
