import Foundation
import NetworkExtension
import OSLog

let log = Logger(subsystem: "labs.trustless.agentic-firewall.network-extension", category: "extension")

autoreleasepool {
    let version = Bundle.main.infoDictionary!["CFBundleShortVersionString"] as! String
    log.error("starting Privacy Guardian \(version, privacy: .public) system extension")
    log.debug("debug-level logging active")
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
