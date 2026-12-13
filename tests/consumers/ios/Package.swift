// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Consumer",
    platforms: [.iOS(.v15)],
    products: [.library(name: "Consumer", targets: ["Consumer"])],
    dependencies: [.package(path: "../Duress")],
    targets: [
        .target(name: "Consumer", dependencies: [.product(name: "Duress", package: "Duress")]),
        .testTarget(name: "ConsumerTests", dependencies: ["Consumer"]),
    ]
)
