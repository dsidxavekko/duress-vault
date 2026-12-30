import CryptoKit
import Foundation
import Security
import XCTest

@testable import Duress

/// Runs the iOS build of duress-ffi (simulator or device) through the Swift bindings.
final class DuressTests: XCTestCase {
    let fast = CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1), maxAttempts: 0)
    let noDelay = VaultConfig(deviceSecret: nil, minUnlockMs: 0, allowWithoutDeviceSecret: true)

    func b(_ s: String) -> Data { Data(s.utf8) }
    func prof(_ s: String) -> Profile { Profile(secret: b(s), settings: b("{}")) }

    /// Storage implemented in Swift and called back from Rust.
    final class MemStorage: VaultStorage, @unchecked Sendable {
        var data: Data?
        var stores = 0
        func load() throws -> Data? { data }
        func store(bytes: Data) throws {
            stores += 1
            data = bytes
        }
        func delete() throws { data = nil }
    }

    var st: MemStorage!
    var vault: Vault!
    var decoy: UInt32 = 0

    override func setUpWithError() throws {
        st = MemStorage()
        vault = try Vault.withStorage(storage: st, config: noDelay)
        let admin = try vault.create(config: fast, primaryPin: b("482915"), profile: prof("real"))
        decoy = try admin.addDecoy(pin: b("1379"), profile: prof("decoy"))
        _ = try admin.addPanic(pin: b("0000"), opens: decoy, alsoWipe: [])
    }

    func secretOf(_ pin: String) throws -> String {
        String(decoding: try vault.unlock(pin: b(pin)).profile().secret, as: UTF8.self)
    }

    func assertInvalidPin(_ block: () throws -> Void, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try block(), file: file, line: line) { error in
            guard case DuressError.InvalidPin = error else {
                return XCTFail("expected InvalidPin, got \(error)", file: file, line: line)
            }
        }
    }

    func testPrimaryDecoyAndWrongPin() throws {
        XCTAssertEqual(try secretOf("482915"), "real")
        XCTAssertEqual(try secretOf("1379"), "decoy")
        assertInvalidPin { _ = try vault.unlock(pin: b("9999")) }
        XCTAssertEqual(UInt64(st.data!.count), vaultFileLen())
    }

    func testV2MigrationAndSessionPinChange() throws {
        var decoySession = try vault.unlock(pin: b("1379"))
        try decoySession.setSettings(settings: b("{\"fiat\":\"EUR\"}"))
        let key = try decoySession.blobKey()
        let name = try decoySession.blobName(logical: "wallet.db")
        XCTAssertThrowsError(try decoySession.upgradeToV2(), "only the primary migrates")
        XCTAssertThrowsError(try decoySession.changePin(newPin: b("2468")), "v1 has no session PIN change")
        XCTAssertEqual(UInt64(st.data!.count), vaultFileLen())

        try vault.unlock(pin: b("482915")).upgradeToV2()
        XCTAssertEqual(UInt64(st.data!.count), vaultV2FileLen())

        decoySession = try vault.unlock(pin: b("1379"))
        for taken in ["482915", "0000", "1379"] {
            XCTAssertThrowsError(try decoySession.changePin(newPin: b(taken))) { error in
                guard case DuressError.PinInUse = error else { return XCTFail("expected PinInUse for \(taken), got \(error)") }
            }
        }
        try decoySession.changePin(newPin: b("2468"))
        assertInvalidPin { _ = try vault.unlock(pin: b("1379")) }
        let reopened = try Vault.withStorage(storage: st, config: noDelay).unlock(pin: b("2468"))
        XCTAssertEqual(try reopened.profile().settings, b("{\"fiat\":\"EUR\"}"))
        XCTAssertEqual(try reopened.blobKey(), key)
        XCTAssertEqual(try reopened.blobName(logical: "wallet.db"), name)
        XCTAssertEqual(try secretOf("0000"), "decoy") // the panic PIN still opens the decoy
    }

    func testSessionPinChangesAreLimitedUntilAPrimaryUnlock() throws {
        let st = MemStorage()
        let vault = try Vault.withStorage(storage: st, config: noDelay)
        let config = CreateConfig(kdf: fast.kdf, maxAttempts: 3)
        let admin = try vault.create(config: config, primaryPin: b("482915"), profile: prof("real"))
        _ = try admin.addDecoy(pin: b("1379"), profile: prof("decoy"))
        try vault.unlock(pin: b("482915")).upgradeToV2()
        let limit = Int(maxSessionRotations())
        XCTAssertEqual(limit, 5)

        func assertLimit(_ block: () throws -> Void, line: UInt = #line) {
            XCTAssertThrowsError(try block(), line: line) { error in
                guard case DuressError.PinChangeLimit = error else {
                    return XCTFail("expected PinChangeLimit, got \(error)", line: line)
                }
            }
        }

        // The session's own PIN is "in use": it uses up the limit but never counts toward auto-wipe.
        var decoySession = try vault.unlock(pin: b("1379"))
        for _ in 0..<limit {
            XCTAssertThrowsError(try decoySession.changePin(newPin: b("1379"))) { error in
                guard case DuressError.PinInUse = error else { return XCTFail("expected PinInUse, got \(error)") }
            }
        }
        let before = st.data
        assertLimit { try decoySession.changePin(newPin: b("2000")) }
        XCTAssertEqual(st.data, before)
        // A decoy unlock does not reset the limit.
        assertLimit { try vault.unlock(pin: b("1379")).changePin(newPin: b("2000")) }

        // Nothing was wiped; the primary unlock resets the limit.
        let primary = try vault.unlock(pin: b("482915")).profile()
        XCTAssertEqual(primary.secret, b("real"))
        decoySession = try vault.unlock(pin: b("1379"))
        for i in 0..<limit {
            try decoySession.changePin(newPin: b("200\(i)"))
        }
        assertLimit { try decoySession.changePin(newPin: b("3000")) }
        _ = try vault.unlock(pin: b("482915"))
        try decoySession.changePin(newPin: b("3000"))
        XCTAssertEqual(try vault.unlock(pin: b("3000")).profile().secret, b("decoy"))
    }

    func testWipeClearsTheHandle() throws {
        let session = try vault.unlock(pin: b("1379"))
        session.wipe()
        XCTAssertThrowsError(try session.profile()) { error in
            guard case DuressError.Wiped = error else { return XCTFail("expected Wiped, got \(error)") }
        }
        let admin = try vault.openAdmin(pin: b("482915"))
        admin.wipe()
        XCTAssertThrowsError(try admin.profiles())
        XCTAssertEqual(try secretOf("1379"), "decoy")
        let seed = Data(repeating: 0x42, count: 64)
        XCTAssertEqual(checkPins(walletPins: [Data("482915".utf8)], panicPins: [Data("246802".utf8)]), [])
        XCTAssertEqual(checkPins(walletPins: [Data("482915".utf8)], panicPins: [Data("482916".utf8)]),
                       [PinProblem(rule: .panicTooClose, blocking: true, panic: true, index: 0)])
        XCTAssertEqual(try bip85MnemonicBytesFromSeed(seed: seed, words: 12, index: 1),
                       Data(try bip85MnemonicFromSeed(seed: seed, words: 12, index: 1).utf8))
        XCTAssertTrue(heapWipingEnabled())
    }

    func testDecoysNeedADeviceSecretUnlessAllowed() throws {
        let strict = try Vault.withStorage(storage: MemStorage(), config: VaultConfig(deviceSecret: nil, minUnlockMs: 0))
        let admin = try strict.create(config: fast, primaryPin: b("482915"), profile: prof("real"))
        XCTAssertThrowsError(try admin.addDecoy(pin: b("1379"), profile: prof("decoy"))) { error in
            guard case DuressError.InvalidArgument = error else { return XCTFail("expected InvalidArgument, got \(error)") }
        }
    }

    func testPanicWipesRealProfile() throws {
        XCTAssertEqual(try secretOf("0000"), "decoy")
        assertInvalidPin { _ = try vault.unlock(pin: b("482915")) }
        XCTAssertEqual(try secretOf("1379"), "decoy")
    }

    func testManagementOnlyWithPrimaryPin() throws {
        assertInvalidPin { _ = try vault.openAdmin(pin: b("1379")) }
        let kinds = Set(try vault.openAdmin(pin: b("482915")).profiles().map { $0.kind })
        XCTAssertEqual(kinds, [.decoy, .panic])
    }

    /// Keychain variant of the device-secret recipe from docs/INTEGRATION.md.
    func testKeychainDeviceSecretBindsTheFile() throws {
        let account = "c7-test"
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "duress-tests",
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(base as CFDictionary)
        var secret = Data(count: 32)
        _ = secret.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        var add = base
        add[kSecValueData as String] = secret
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        try XCTSkipIf(addStatus == errSecMissingEntitlement, "Keychain needs a host app with entitlements here")
        XCTAssertEqual(addStatus, errSecSuccess)
        defer { SecItemDelete(base as CFDictionary) }

        var query = base
        query[kSecReturnData as String] = true
        var out: AnyObject?
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &out), errSecSuccess)
        let loaded = try XCTUnwrap(out as? Data)
        XCTAssertEqual(loaded, secret)

        let url = FileManager.default.temporaryDirectory.appendingPathComponent("c7")
        try? FileManager.default.removeItem(at: url)
        defer { try? FileManager.default.removeItem(at: url) }
        _ = try Vault.withFile(path: url.path, config: VaultConfig(deviceSecret: loaded, minUnlockMs: 0))
            .create(config: fast, primaryPin: b("2580"), profile: prof("real"))
        let reopened = try Vault.withFile(path: url.path, config: VaultConfig(deviceSecret: loaded, minUnlockMs: 0))
        XCTAssertEqual(String(decoding: try reopened.unlock(pin: b("2580")).profile().secret, as: UTF8.self), "real")
        XCTAssertThrowsError(try Vault.withFile(path: url.path, config: noDelay).unlock(pin: b("2580"))) { error in
            guard case DuressError.Corrupt = error else { return XCTFail("expected Corrupt, got \(error)") }
        }
    }

    /// Secure Enclave variant: P-256 key in the enclave, ECDH with the fixed point, HKDF to 32 bytes.
    /// Run when available. Record the test destination separately to distinguish simulator and device results.
    func testSecureEnclaveDeviceSecretIsStable() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "Secure Enclave unavailable on this target")
        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        // The fixed point of docs/INTEGRATION.md §1. Nobody knows its private half, because x is a hash. Never use the
        // public half of a generated key pair instead: whoever has its private half can derive the secret.
        let appPoint = Data([
            0x04,
            0xf6, 0xcd, 0x38, 0x04, 0x06, 0xdc, 0xa5, 0x62, 0xf2, 0x73, 0xd1, 0x04, 0x8e, 0x6f, 0x1d, 0x28,
            0x02, 0xba, 0x6b, 0xa5, 0x8c, 0x22, 0xb2, 0x44, 0x2a, 0x38, 0x8f, 0xd4, 0xdd, 0xa5, 0x5d, 0x12,
            0xda, 0xca, 0x80, 0x1b, 0x4c, 0xb5, 0xf0, 0xc9, 0x4a, 0xc1, 0xe1, 0xfc, 0x7c, 0x6f, 0x81, 0x3d,
            0x39, 0x1b, 0xc5, 0x67, 0xd0, 0x76, 0x3b, 0xe2, 0x4a, 0x52, 0x78, 0xcb, 0xc3, 0x75, 0x11, 0x7c,
        ])
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: appPoint)
        func derive() throws -> Data {
            let shared = try enclaveKey.sharedSecretFromKeyAgreement(with: peer)
            return shared.hkdfDerivedSymmetricKey(
                using: SHA256.self, salt: Data(), sharedInfo: Data("duress/v1/device-secret".utf8),
                outputByteCount: 32
            ).withUnsafeBytes { Data($0) }
        }
        let a = try derive()
        XCTAssertEqual(a.count, 32)
        XCTAssertEqual(a, try derive())
    }

    /// Real Argon2id cost with the default parameters (64 MiB, t=3).
    func testDefaultKdfTiming() throws {
        let v = try Vault.withStorage(storage: MemStorage(), config: noDelay)
        _ = try v.create(config: CreateConfig(kdf: KdfConfig(mCostKib: 65536, tCost: 3, pCost: 1), maxAttempts: 0),
                         primaryPin: b("1"), profile: prof("x"))
        let start = Date()
        _ = try v.unlock(pin: b("1"))
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        print("DuressTiming: default Argon2id unlock: \(ms) ms")
        XCTAssertLessThan(ms, 30_000)
    }

    /// A session whose view is stale writes nothing and takes the stored profile, so the next save can merge.
    func testConditionalSaveRefusesAStaleView() throws {
        let stale = try vault.unlock(pin: b("1379"))
        try vault.unlock(pin: b("1379")).setSettings(settings: b("other"))
        XCTAssertFalse(try stale.saveIfUnchanged(profile: prof("lost")))
        XCTAssertEqual(try secretOf("1379"), "decoy")
        XCTAssertEqual(String(decoding: try stale.profile().settings, as: UTF8.self), "other")
        XCTAssertTrue(try stale.saveIfUnchanged(profile: prof("merged")))
        XCTAssertEqual(try secretOf("1379"), "merged")

        let admin = try vault.openAdmin(pin: b("482915"))
        try vault.unlock(pin: b("482915")).setSettings(settings: b("other"))
        XCTAssertFalse(try admin.saveIfUnchanged(profile: prof("lost")))
        XCTAssertEqual(try secretOf("482915"), "real")
        XCTAssertTrue(try admin.saveIfUnchanged(profile: prof("real-2")))
        XCTAssertEqual(try secretOf("482915"), "real-2")
    }

    /// Storage that `check_storage` may call from two threads at once.
    class LockedStorage: VaultStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var data: Data?
        func load() throws -> Data? { lock.withLock { data } }
        func store(bytes: Data) throws {
            let kept = transform(bytes)
            lock.withLock { data = kept }
        }
        func delete() throws { lock.withLock { data = nil } }
        func transform(_ bytes: Data) -> Data { bytes }
    }

    /// Keeps only what survives a round trip through UTF-8 text, as a text-only preference store would.
    final class TextStorage: LockedStorage, @unchecked Sendable {
        override func transform(_ bytes: Data) -> Data { Data(String(decoding: bytes, as: UTF8.self).utf8) }
    }

    func testStorageChecks() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let lock = dir.appendingPathComponent("c7.lock").path

        let storage = LockedStorage()
        let checks = checkStorage(storage: storage, reopen: storage, lockPath: lock, threads: true)
        XCTAssertEqual(checks.count, 9)
        for c in checks {
            XCTAssertEqual(c.outcome, .passed, "\(c.name): \(c.detail)")
        }
        let again = checkStorage(storage: storage, reopen: nil, lockPath: nil, threads: false)
        XCTAssertEqual(again.map(\.name), ["starts_empty"])
        XCTAssertEqual(again.first?.outcome, .failed)

        let text = TextStorage()
        let outcomes = Dictionary(uniqueKeysWithValues:
            checkStorage(storage: text, reopen: text, lockPath: nil, threads: false).map { ($0.name, $0.outcome) })
        XCTAssertEqual(outcomes["binary_safe"], .failed)
        XCTAssertEqual(outcomes["whole_files_while_writing"], .skipped)
    }

    func testBip85() throws {
        XCTAssertEqual(try coldcardDecoyIndex(words: 24, n: 1), 1001)
    }

    /// The bytes stay in the app's storage; the named lock file holds no data and is held by every operation, so
    /// another holder of it (an app extension, a second process) blocks the vault until it lets go.
    func testStorageWithLockFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let lock = dir.appendingPathComponent("c7.lock").path
        let storage = MemStorage()
        let v = try Vault.withStorageAndLockFile(storage: storage, lockPath: lock, config: noDelay)
        _ = try v.create(config: fast, primaryPin: b("482915"), profile: prof("real"))
        XCTAssertEqual(UInt64(storage.data!.count), vaultFileLen())
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: lock)[.size] as? UInt64, 0)
        XCTAssertEqual(String(decoding: try v.unlock(pin: b("482915")).profile().secret, as: UTF8.self), "real")

        let fd = open(lock, O_RDONLY)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX), 0)
        let done = DispatchSemaphore(value: 0)
        let wrong = b("999999")
        DispatchQueue.global().async {
            do {
                _ = try v.unlock(pin: wrong)
                XCTFail("a wrong PIN opened the vault")
            } catch {}
            done.signal()
        }
        XCTAssertEqual(done.wait(timeout: .now() + 0.4), .timedOut, "unlock ran while the lock file was held")
        XCTAssertEqual(flock(fd, LOCK_UN), 0)
        XCTAssertEqual(done.wait(timeout: .now() + 10), .success)
    }
}
