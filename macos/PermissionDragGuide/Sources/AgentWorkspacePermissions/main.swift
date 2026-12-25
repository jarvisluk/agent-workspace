import Foundation

#if os(macOS)
import AppKit

struct CLIOptions {
    var binaryURL: URL = Bundle.main.bundleURL
    var bundleID: String = TCCHelper.defaultBundleID
    var permission: PermissionID = .screenRecording
    var resetOnly: Bool = false
    var probeJSON: Bool = false
    var dryRun: Bool = false
    var snapshotPath: String? = nil

    static func parse(_ args: [String]) -> CLIOptions {
        var opts = CLIOptions()
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--binary":
                if i + 1 < args.count {
                    opts.binaryURL = URL(fileURLWithPath: args[i + 1])
                    i += 2
                    continue
                }
            case "--bundle-id":
                if i + 1 < args.count {
                    opts.bundleID = args[i + 1]
                    i += 2
                    continue
                }
            case "--permission", "-p":
                if i + 1 < args.count {
                    opts.permission = PermissionID.parse(args[i + 1])
                    i += 2
                    continue
                }
            case "--reset":
                opts.resetOnly = true
            case "--probe-json":
                opts.probeJSON = true
            case "--dry-run":
                opts.dryRun = true
            case "--snapshot":
                if i + 1 < args.count {
                    opts.snapshotPath = args[i + 1]
                    i += 2
                    continue
                }
            default:
                break
            }
            i += 1
        }
        return opts
    }
}

let opts = CLIOptions.parse(Array(CommandLine.arguments.dropFirst()))

if opts.probeJSON {
    var payload: [String: String] = [:]
    for perm in PermissionID.allCases {
        payload[perm.rawValue] = TCCHelper.checkStatus(for: perm).rawValue
    }
    if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
       let json = String(data: data, encoding: .utf8)
    {
        print(json)
        exit(0)
    }
    exit(1)
}

if opts.resetOnly {
    let services = PermissionID.allCases.flatMap(\.tccServices)
    let ok = TCCHelper.reset(services: services, bundleID: opts.bundleID, dryRun: opts.dryRun)
    exit(ok ? 0 : 1)
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)

MainActor.assumeIsolated {
    let controller = PermissionDragGuideController(
        targetURL: opts.binaryURL,
        bundleID: opts.bundleID,
        initialPermission: opts.permission
    )
    controller.show()

    if let snapshotPath = opts.snapshotPath {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
            let ok = controller.writeSnapshot(to: snapshotPath)
            exit(ok ? 0 : 1)
        }
    }
}

app.run()
#else
print("AgentWorkspacePermissions UI helper is only supported on macOS.")
#endif
