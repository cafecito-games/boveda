// swift-tools-version: 6.2
// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import PackageDescription

let package = Package(
    name: "BovedaDesign",
    platforms: [
        .iOS(.v26),
        .macOS(.v26)
    ],
    products: [
        .library(
            name: "BovedaDesign",
            targets: ["BovedaDesign"]
        )
    ],
    targets: [
        .target(
            name: "BovedaDesign",
            swiftSettings: [
                .defaultIsolation(MainActor.self)
            ]
        ),
        .testTarget(
            name: "BovedaDesignTests",
            dependencies: ["BovedaDesign"],
            swiftSettings: [
                .defaultIsolation(MainActor.self)
            ]
        )
    ],
    swiftLanguageModes: [.v6]
)
