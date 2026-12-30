import Duress
import Foundation
import XCTest

/// The app's wallet from before the vault: one secret behind one PIN, for example a Keychain item.
/// Every call passes a failed read on as an error. "Could not read" must never look like "there is none".
protocol OldWallet: Sendable {
    func exists() throws -> Bool
    /// The secret, or nil for a wrong PIN. The app's own limit on wrong PINs stays in force here.
    func open(pin: Data) throws -> Data?
    /// Deletes the secret and its key.
    func delete() throws
}

/// The device secret of docs/INTEGRATION.md §1. An app uses `DeviceSecret` of the demo's AppDelegate.swift here.
protocol DeviceKey: Sendable {
    /// Creates the key only while there is no vault file. With a file and no key it throws `DeviceKeyMissing`.
    func secret(vaultFile: URL) throws -> Data
}

struct DeviceKeyMissing: Error {}

/// Moves an existing wallet into a vault on the first unlock with its PIN. Keep one instance from the start of the app to its
/// end: `movedInThisRun` lives in memory, and a new instance would delete the old wallet before the restart it waits for.
private actor MigratingWallet {
    enum Failure: Error { case wrongPin, notSetUp, copyDiffers, vaultReadable, alreadySetUp }

    private let file: URL
    private let key: DeviceKey
    private let old: OldWallet
    private let costs: CreateConfig
    private let minUnlockMs: UInt64
    private var session: Session?
    private var movedInThisRun = false

    init(file: URL, key: DeviceKey, old: OldWallet, costs: CreateConfig, minUnlockMs: UInt64) {
        (self.file, self.key, self.old, self.costs, self.minUnlockMs) = (file, key, old, costs, minUnlockMs)
    }

    /// The only way in, for the lock screen and for every other prompt that takes the PIN.
    func unlock(pin: Data) throws {
        lock()
        if FileManager.default.fileExists(atPath: file.path) {
            session = try openVault().unlock(pin: pin)
            // The vault has now opened after a restart, so the old wallet can go. A failure here must not keep the
            // user out: the old wallet stays, hidden profiles stay unavailable, and the next unlock tries again.
            if !movedInThisRun { try? removeOldWallet(pin: pin) }
            return
        }
        guard try old.exists() else { throw Failure.notSetUp }
        guard let secret = try old.open(pin: pin) else { throw Failure.wrongPin }
        // Before the work: `create` can fail after it has made the vault, and the next unlock in this run would then take
        // the vault for one that survived a restart.
        movedInThisRun = true
        try create(secret: secret, pin: pin)
    }

    /// First launch, or a restore from the recovery phrase.
    func setUp(secret: Data, pin: Data) throws {
        guard try !old.exists() else { throw Failure.alreadySetUp }
        lock()
        try create(secret: secret, pin: pin)
    }

    func lock() {
        session?.wipe()
        session = nil
    }

    func secret() throws -> Data? { try session?.profile().secret }

    /// Whether decoys, panic PINs, auto-wipe and PIN changes may be offered. While the old wallet exists, its PIN opens
    /// the real wallet whatever happens to the vault.
    func oldWalletIsGone() throws -> Bool { try !old.exists() }

    /// Only after a restart did not bring the key back and, without an old wallet, after the user entered the recovery
    /// phrase. Refuses while the key is there, and passes on any other error, which may be temporary.
    func discardUnreadableVault() throws {
        do {
            _ = try key.secret(vaultFile: file)
        } catch is DeviceKeyMissing {
            lock()
            // `delete()` keeps the lock file. Do not remove files by hand.
            try Vault.withFile(path: file.path, config: VaultConfig(deviceSecret: nil, minUnlockMs: minUnlockMs)).delete()
            movedInThisRun = false
            return
        }
        throw Failure.vaultReadable
    }

    private func openVault() throws -> Vault {
        try Vault.withFile(path: file.path, config: VaultConfig(deviceSecret: key.secret(vaultFile: file),
                                                                minUnlockMs: minUnlockMs))
    }

    private func create(secret: Data, pin: Data) throws {
        try openVault().create(config: costs, primaryPin: pin, profile: Profile(secret: secret, settings: Data())).wipe()
        // Prove it: fetch the device secret again and open the file through a new handle.
        let check = try openVault().unlock(pin: pin)
        guard try check.profile().secret == secret else {
            check.wipe()
            throw Failure.copyDiffers
        }
        session = check
    }

    private func removeOldWallet(pin: Data) throws {
        guard try old.exists() else { return }
        guard let session, try old.open(pin: pin) == session.profile().secret else { throw Failure.copyDiffers }
        try old.delete()
    }
}

/// Every test starts with an existing wallet. `launch()` stands for a launch of the app.
final class MigrationExample: XCTestCase {
    private final class FakeOldWallet: OldWallet, @unchecked Sendable {
        var stored: (pin: Data, secret: Data)?
        var deletionFails = false
        var readFails = false
        struct Unavailable: Error {}

        init(pin: Data, secret: Data) { stored = (pin, secret) }
        func exists() throws -> Bool {
            if readFails { throw Unavailable() }
            return stored != nil
        }
        func open(pin: Data) throws -> Data? { stored?.pin == pin ? stored?.secret : nil }
        func delete() throws {
            if deletionFails { throw Unavailable() }
            stored = nil
        }
    }

    private final class FakeKey: DeviceKey, @unchecked Sendable {
        var value: Data?
        var fails = false
        var calls = 0
        /// The call that fails once, as the Keychain does when the phone locks at that moment.
        var failingCall: Int?
        struct Unavailable: Error {}

        func secret(vaultFile: URL) throws -> Data {
            calls += 1
            if fails || calls == failingCall { throw Unavailable() }
            if let value { return value }
            if FileManager.default.fileExists(atPath: vaultFile.path) { throw DeviceKeyMissing() }
            let new = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
            value = new
            return new
        }
    }

    // Synthetic test data and fast test parameters only.
    private let pin = Data("482915".utf8)
    private let wrong = Data("9999".utf8)
    private let secret = Data([1, 2, 3])
    private var directory: URL!
    private var file: URL { directory.appendingPathComponent("c7") }
    private var old: FakeOldWallet!
    private var key: FakeKey!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        // The directory, not the file: the library replaces the file on every write.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        old = FakeOldWallet(pin: pin, secret: secret)
        key = FakeKey()
    }

    override func tearDownWithError() throws { try FileManager.default.removeItem(at: directory) }

    private func launch() -> MigratingWallet {
        MigratingWallet(file: file, key: key, old: old,
                        costs: CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1), maxAttempts: 0),
                        minUnlockMs: 0)
    }

    private var vaultExists: Bool { FileManager.default.fileExists(atPath: file.path) }

    private func assertFails(_ what: String, line: UInt = #line, _ block: () async throws -> Void,
                             _ expected: (Error) -> Bool) async {
        do {
            try await block()
            XCTFail("\(what): no error", line: line)
        } catch {
            XCTAssertTrue(expected(error), "\(what): \(error)", line: line)
        }
    }

    func testMoveThenDeleteAfterRestart() async throws {
        let first = launch()
        await assertFails("wrong PIN") { try await first.unlock(pin: self.wrong) } _: {
            if case MigratingWallet.Failure.wrongPin = $0 { true } else { false }
        }
        XCTAssertFalse(vaultExists)

        try await first.unlock(pin: pin)
        var opened = try await first.secret()
        XCTAssertEqual(opened, secret)
        try await first.unlock(pin: pin)
        XCTAssertNotNil(old.stored, "deleted before the vault opened in a new run")
        var gone = try await first.oldWalletIsGone()
        XCTAssertFalse(gone)

        let second = launch()
        await assertFails("wrong PIN") { try await second.unlock(pin: self.wrong) } _: {
            if case DuressError.InvalidPin = $0 { true } else { false }
        }
        XCTAssertNotNil(old.stored)
        try await second.unlock(pin: pin)
        opened = try await second.secret()
        XCTAssertEqual(opened, secret)
        XCTAssertNil(old.stored)
        gone = try await second.oldWalletIsGone()
        XCTAssertTrue(gone)
    }

    func testErrorAfterTheVaultIsMadeKeepsTheOldWalletUntilARestart() async throws {
        let first = launch()
        key.failingCall = 2  // the check right after the vault was created
        await assertFails("key unavailable") { try await first.unlock(pin: self.pin) } _: { $0 is FakeKey.Unavailable }
        XCTAssertTrue(vaultExists)
        try await first.unlock(pin: pin)
        XCTAssertNotNil(old.stored, "deleted before the vault opened in a new run")
        try await launch().unlock(pin: pin)
        XCTAssertNil(old.stored)
    }

    func testFailedDeletionIsTriedAgain() async throws {
        try await launch().unlock(pin: pin)
        old.deletionFails = true
        let second = launch()
        try await second.unlock(pin: pin)
        let opened = try await second.secret()
        XCTAssertEqual(opened, secret)
        var gone = try await second.oldWalletIsGone()
        XCTAssertFalse(gone)
        old.deletionFails = false
        try await second.unlock(pin: pin)
        gone = try await second.oldWalletIsGone()
        XCTAssertTrue(gone)
    }

    func testAnOldWalletWithAnotherSecretIsKept() async throws {
        try await launch().unlock(pin: pin)
        old.stored = (pin, Data([9]))
        try await launch().unlock(pin: pin)
        XCTAssertNotNil(old.stored)
    }

    func testTemporaryErrorsChangeNothing() async throws {
        old.readFails = true
        await assertFails("old wallet unreadable") { try await self.launch().unlock(pin: self.pin) } _: {
            $0 is FakeOldWallet.Unavailable
        }
        XCTAssertFalse(vaultExists)
        old.readFails = false
        try await launch().unlock(pin: pin)
        let before = try Data(contentsOf: file)
        key.fails = true
        await assertFails("key unavailable") { try await self.launch().unlock(pin: self.pin) } _: { $0 is FakeKey.Unavailable }
        await assertFails("key unavailable") { try await self.launch().discardUnreadableVault() } _: {
            $0 is FakeKey.Unavailable
        }
        key.fails = false
        await assertFails("key there") { try await self.launch().discardUnreadableVault() } _: {
            if case MigratingWallet.Failure.vaultReadable = $0 { true } else { false }
        }
        XCTAssertEqual(try Data(contentsOf: file), before)
    }

    func testLostKeyWhileTheOldWalletExists() async throws {
        try await launch().unlock(pin: pin)
        key.value = nil
        let app = launch()
        await assertFails("key missing") { try await app.unlock(pin: self.pin) } _: { $0 is DeviceKeyMissing }
        XCTAssertNil(key.value, "a new key was made for a file it cannot open")
        try await app.discardUnreadableVault()
        try await app.unlock(pin: pin)
        let opened = try await app.secret()
        XCTAssertEqual(opened, secret)
        XCTAssertNotNil(old.stored)
    }

    func testLostKeyRestoresFromTheRecoveryPhrase() async throws {
        try await launch().unlock(pin: pin)
        try await launch().unlock(pin: pin)
        XCTAssertNil(old.stored)
        key.value = nil
        let app = launch()
        await assertFails("key missing") { try await app.unlock(pin: self.pin) } _: { $0 is DeviceKeyMissing }
        // The app asks for the recovery phrase and checks it here, before anything is deleted.
        try await app.discardUnreadableVault()
        let newPin = Data("2580".utf8)
        try await app.setUp(secret: secret, pin: newPin)
        let restarted = launch()
        try await restarted.unlock(pin: newPin)
        let opened = try await restarted.secret()
        XCTAssertEqual(opened, secret)
    }
}
