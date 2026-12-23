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
        // The privacy manifest: the library reads metadata of the vault file (fstat), and Apple asks for the reason.
        .target(name: "Duress", dependencies: ["DuressFFI"], resources: [.process("PrivacyInfo.xcprivacy")]),
        .testTarget(name: "DuressTests", dependencies: ["Duress"]),
    ]
)
