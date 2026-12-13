import Duress
import Foundation
import XCTest

/// One instance per vault. Serialize blocking calls away from the main actor.
private actor AppVault {
    private let vault: Vault
    private var session: Session?

    init(file: URL, config: VaultConfig) throws {
        vault = try Vault.withFile(path: file.path, config: config)
    }

    func unlock(pin: Data) throws {
        lock()
        session = try vault.unlock(pin: pin)
    }

    func lock() {
        session?.wipe()
        session = nil
    }

    enum StateError: Error { case locked }

    func settings() throws -> Data {
        guard let session else { throw StateError.locked }
        return try session.profile().settings
    }

    func save(settings: Data) throws {
        guard let session else { throw StateError.locked }
        try session.setSettings(settings: settings)
    }
}

final class IntegrationExample: XCTestCase {
    func testSwitchLockAndReopen() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("c7")

        // Synthetic test data and fast test parameters only.
        let config = VaultConfig(deviceSecret: Data(repeating: 42, count: 32), minUnlockMs: 0)
        let primary = Data("482915".utf8)
        let other = Data("1379".utf8)
        do {
            let vault = try Vault.withFile(path: file.path, config: config)
            let fast = CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1), maxAttempts: 0)
            let admin = try vault.create(config: fast, primaryPin: primary,
                                         profile: Profile(secret: Data([1]), settings: Data([10])))
            defer { admin.wipe() }
            _ = try admin.addDecoy(pin: other, profile: Profile(secret: Data([2]), settings: Data([20])))
        }

        let app = try AppVault(file: file, config: config)
        try await app.unlock(pin: other)
        try await app.save(settings: Data([21]))
        try await app.unlock(pin: primary)
        let unchanged = try await app.settings()
        XCTAssertEqual(unchanged, Data([10]))
        do {
            try await app.unlock(pin: Data("9999".utf8))
            XCTFail("Unexpected success")
        } catch DuressError.InvalidPin {}
        do {
            _ = try await app.settings()
            XCTFail("Old session still accessible")
        } catch AppVault.StateError.locked {}

        let reopened = try AppVault(file: file, config: config)
        try await reopened.unlock(pin: other)
        let saved = try await reopened.settings()
        XCTAssertEqual(saved, Data([21]))
        await reopened.lock()
        do {
            try await reopened.save(settings: Data())
            XCTFail("Write after lock")
        } catch AppVault.StateError.locked {}
    }
}
