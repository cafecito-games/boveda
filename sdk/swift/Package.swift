// swift-tools-version: 6.2
// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import PackageDescription

let nonisolatedSwift6Settings: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .defaultIsolation(nil),
]

let package = Package(
    name: "BovedaKit",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
    ],
    products: [
        .library(
            name: "BovedaCore",
            targets: ["BovedaCore"]
        ),
        .library(
            name: "BovedaAPI",
            targets: ["BovedaAPI"]
        ),
        .library(
            name: "BovedaCredentials",
            targets: ["BovedaCredentials"]
        ),
        .library(
            name: "BovedaCache",
            targets: ["BovedaCache"]
        ),
        .library(
            name: "BovedaTestSupport",
            targets: ["BovedaTestSupport"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-openapi-generator", from: "1.14.0"),
        .package(url: "https://github.com/apple/swift-openapi-runtime", from: "1.13.0"),
        .package(url: "https://github.com/apple/swift-openapi-urlsession", from: "1.4.0"),
    ],
    targets: [
        .target(
            name: "BovedaCore",
            swiftSettings: nonisolatedSwift6Settings
        ),
        .target(
            name: "WorkloadClient",
            dependencies: [
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
            ],
            swiftSettings: nonisolatedSwift6Settings,
            plugins: [
                .plugin(name: "OpenAPIGenerator", package: "swift-openapi-generator"),
            ]
        ),
        .target(
            name: "AdminClient",
            dependencies: [
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
            ],
            swiftSettings: nonisolatedSwift6Settings,
            plugins: [
                .plugin(name: "OpenAPIGenerator", package: "swift-openapi-generator"),
            ]
        ),
        .target(
            name: "BovedaAPI",
            dependencies: [
                "BovedaCore",
                "WorkloadClient",
                "AdminClient",
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
                .product(name: "OpenAPIURLSession", package: "swift-openapi-urlsession"),
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .target(
            name: "BovedaCredentials",
            dependencies: [
                "BovedaCore",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .target(
            name: "BovedaCache",
            dependencies: [
                "BovedaCore",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .target(
            name: "BovedaTestSupport",
            dependencies: [
                "BovedaCore",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .testTarget(
            name: "BovedaCoreTests",
            dependencies: [
                "BovedaCore",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .testTarget(
            name: "BovedaAPITests",
            dependencies: [
                "BovedaAPI",
                "BovedaCore",
                "BovedaTestSupport",
                "WorkloadClient",
                "AdminClient",
                .product(name: "OpenAPIRuntime", package: "swift-openapi-runtime"),
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .testTarget(
            name: "BovedaCredentialsTests",
            dependencies: [
                "BovedaCredentials",
                "BovedaCore",
                "BovedaTestSupport",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
        .testTarget(
            name: "BovedaCacheTests",
            dependencies: [
                "BovedaCache",
                "BovedaCore",
                "BovedaTestSupport",
            ],
            swiftSettings: nonisolatedSwift6Settings
        ),
    ],
    swiftLanguageModes: [.v6]
)
