// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AgentWorkspacePermissions",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(
            name: "AgentWorkspacePermissions",
            targets: ["AgentWorkspacePermissions"]
        )
    ],
    targets: [
        .executableTarget(
            name: "AgentWorkspacePermissions",
            path: "Sources/AgentWorkspacePermissions"
        )
    ]
)
