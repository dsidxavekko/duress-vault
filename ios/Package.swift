// swift-tools-version:5.9
// Swift package wrapping duress-ffi. DuressFFI.xcframework and Sources/Duress/duress_ffi.swift are generated
// by scripts/build-ios.sh and are not committed.
import PackageDescription

let package = Package(
    name: "Duress",
    platforms: [.iOS(.v15)],
    products: [.library(name: "Duress", targets: ["Duress"])],
    targets: [
        .binaryTarget(name: "DuressFFI", path: "DuressFFI.xcframework"),
        .target(name: "Duress", dependencies: ["DuressFFI"]),
        .testTarget(name: "DuressTests", dependencies: ["Duress"]),
    ]
)
