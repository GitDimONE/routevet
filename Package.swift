// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "routevet",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .executable(name: "routevet", targets: ["routevet"]),
        .library(name: "RouteVetCore", targets: ["RouteVetCore"]),
    ],
    targets: [
        .target(
            name: "RouteVetCore",
            linkerSettings: [
                .linkedFramework("IOKit"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .executableTarget(
            name: "routevet",
            dependencies: ["RouteVetCore"]
        ),
        .testTarget(
            name: "RouteVetCoreTests",
            dependencies: ["RouteVetCore"]
        ),
    ]
)
