// swift-tools-version: 6.2
// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

import PackageDescription

let mainActorSwift6Settings: [SwiftSetting] = [
    .swiftLanguageMode(.v6),
    .defaultIsolation(MainActor.self),
]

let package = Package(
    name: "BovedaFeatures",
    platforms: [
        .iOS(.v26),
        .macOS(.v26),
    ],
    products: [
        .library(
            name: "BovedaFeatures",
            targets: [
                "FeatureShared",
                "FeatureEnrollment",
                "FeatureBrowse",
                "FeatureActivity",
                "FeatureAdmin",
                "FeatureSettings",
            ]
        ),
        .library(name: "FeatureShared", targets: ["FeatureShared"]),
        .library(name: "FeatureEnrollment", targets: ["FeatureEnrollment"]),
        .library(name: "FeatureBrowse", targets: ["FeatureBrowse"]),
        .library(name: "FeatureActivity", targets: ["FeatureActivity"]),
        .library(name: "FeatureAdmin", targets: ["FeatureAdmin"]),
        .library(name: "FeatureSettings", targets: ["FeatureSettings"]),
    ],
    dependencies: [
        .package(path: "../../../sdk/swift"),
        .package(path: "../BovedaDesign"),
    ],
    targets: [
        .target(
            name: "FeatureShared",
            dependencies: [
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .target(
            name: "FeatureEnrollment",
            dependencies: [
                "FeatureShared",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .target(
            name: "FeatureBrowse",
            dependencies: [
                "FeatureShared",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .target(
            name: "FeatureActivity",
            dependencies: [
                "FeatureShared",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .target(
            name: "FeatureAdmin",
            dependencies: [
                "FeatureShared",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .target(
            name: "FeatureSettings",
            dependencies: [
                "FeatureShared",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaDesign", package: "BovedaDesign"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .testTarget(
            name: "FeatureBrowseTests",
            dependencies: [
                "FeatureShared",
                "FeatureEnrollment",
                "FeatureBrowse",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaTestSupport", package: "swift"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
        .testTarget(
            name: "FeatureOperationsTests",
            dependencies: [
                "FeatureShared",
                "FeatureActivity",
                "FeatureAdmin",
                "FeatureSettings",
                .product(name: "BovedaCore", package: "swift"),
                .product(name: "BovedaTestSupport", package: "swift"),
            ],
            swiftSettings: mainActorSwift6Settings
        ),
    ],
    swiftLanguageModes: [.v6]
)
