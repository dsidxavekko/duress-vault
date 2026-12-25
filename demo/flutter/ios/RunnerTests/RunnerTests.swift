import CryptoKit
import Foundation
import Security
import Testing

@testable import Runner

/// The device-secret recipe in AppDelegate.swift (docs/INTEGRATION.md §1). Runs in the demo app as host, so the
/// Keychain has the app's entitlements. Serialized: the tests delete and recreate the same Keychain items, under a
/// service of their own, so the vault of a demo installed on the same device stays readable.
@Suite(.serialized)
struct DeviceSecretTests {

  private static let service = "c7-tests"

  /// A path without a file: no vault yet.
  private let noVault = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path

  private func secret() throws -> Data { try DeviceSecret.get(vaultFile: noVault, service: Self.service) }

  private func item(_ account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.service,
      kSecAttrAccount as String: account,
    ]
  }

  private func stored(_ account: String) -> Data? {
    var query = item(account)
    query[kSecReturnData as String] = true
    var out: AnyObject?
    return SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
  }

  /// Removes the tests' Keychain items, so the next `secret()` is a first call.
  private func reset() {
    for account in ["se", "se2", "kc"] {
      SecItemDelete(item(account) as CFDictionary)
    }
  }

  @Test func secretIsStableAcrossCalls() throws {
    reset()
    defer { reset() }
    let first = try secret()
    #expect(first.count == 32)
    #expect(try secret() == first)
  }

  /// The peer point follows from its label alone, so nobody can know its private half (docs/INTEGRATION.md §1).
  @available(iOS 16, *)
  @Test func peerPointIsDerivedFromItsLabel() throws {
    let label = Data("duress/v1/device-secret/app-point".utf8)
    let derived = (UInt8.min...UInt8.max).lazy.compactMap { i in
      // 0x02: compressed point with the even y. The initializer refuses an x that is not on the curve.
      try? P256.KeyAgreement.PublicKey(compressedRepresentation: Data([2]) + Data(SHA256.hash(data: label + [i])))
    }.first
    #expect(try #require(derived).x963Representation == DeviceSecret.appPoint)
  }

  /// The stored handle contains the enclave key's public half in clear. Together with the constants of the app it
  /// must not give the secret: otherwise a copy of the Keychain item replaces the enclave.
  @Test(.enabled(if: SecureEnclave.isAvailable)) func storedItemAndAppConstantsDoNotGiveTheSecret() throws {
    reset()
    defer { reset() }
    let expected = try secret()
    let blob = [UInt8](try #require(stored("se2")))
    let info = Data("duress/v1/device-secret".utf8)
    let label = Data("duress/v1/device-secret/app-point".utf8)
    let point = DeviceSecret.appPoint
    let scalars =
      [Data(repeating: 0x2a, count: 32), point.subdata(in: 1..<33), point.subdata(in: 33..<65)]
      + [info, label, label + [0], label + [1]].map { Data(SHA256.hash(data: $0)) }
    var points = 0
    for start in 0...(blob.count - 65) {
      let window = Data(blob[start..<(start + 65)])
      guard let enclavePublic = try? P256.KeyAgreement.PublicKey(x963Representation: window) else { continue }
      points += 1
      for scalar in scalars {
        let guess = try P256.KeyAgreement.PrivateKey(rawRepresentation: scalar)
          .sharedSecretFromKeyAgreement(with: enclavePublic)
          .hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: info, outputByteCount: 32)
          .withUnsafeBytes { Data($0) }
        #expect(guess != expected)
      }
    }
    #expect(points > 0, "no public key found in the handle: this test no longer checks anything")
  }

  /// A key of the earlier recipe (account "se") is neither used nor deleted.
  @Test(.enabled(if: SecureEnclave.isAvailable)) func earlierKeyIsLeftAlone() throws {
    reset()
    defer { reset() }
    let earlier = try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation
    var add = item("se")
    add[kSecValueData as String] = earlier
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    #expect(SecItemAdd(add as CFDictionary, nil) == errSecSuccess)
    _ = try secret()
    #expect(stored("se") == earlier)
    #expect(try #require(stored("se2")) != earlier)
  }

  /// A vault that only the earlier recipe's key belongs to is reported, and no new key is made. With the new key next to
  /// the old one the vault is the new recipe's.
  @Test(.enabled(if: SecureEnclave.isAvailable)) func vaultOfTheEarlierRecipeIsReported() throws {
    reset()
    defer { reset() }
    var add = item("se")
    add[kSecValueData as String] = try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation
    add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    #expect(SecItemAdd(add as CFDictionary, nil) == errSecSuccess)
    let vault = noVault + "-vault"
    #expect(FileManager.default.createFile(atPath: vault, contents: Data([1])))
    defer { try? FileManager.default.removeItem(atPath: vault) }
    #expect(throws: DeviceSecret.EarlierRecipe.self) {
      try DeviceSecret.get(vaultFile: vault, service: Self.service)
    }
    #expect(stored("se2") == nil)
    let fresh = try secret()
    #expect(try DeviceSecret.get(vaultFile: vault, service: Self.service) == fresh)
  }

  private static let enclavePaths = SecureEnclave.isAvailable ? [true, false] : [false]

  /// With a vault file and no key, no new key is made: it could never open the file. Both with the enclave and without.
  @Test(arguments: enclavePaths) func vaultWithoutAKeyIsReported(useEnclave: Bool) throws {
    reset()
    defer { reset() }
    let vault = noVault + "-vault"
    #expect(FileManager.default.createFile(atPath: vault, contents: Data([1])))
    defer { try? FileManager.default.removeItem(atPath: vault) }
    #expect(throws: DeviceSecret.KeyMissing.self) {
      try DeviceSecret.get(vaultFile: vault, service: Self.service, useEnclave: useEnclave)
    }
    #expect(stored("se2") == nil)
    #expect(stored("kc") == nil)
  }

  @Test(arguments: enclavePaths) func existingKeyOpensAnExistingVault(useEnclave: Bool) throws {
    reset()
    defer { reset() }
    let first = try DeviceSecret.get(vaultFile: noVault, service: Self.service, useEnclave: useEnclave)
    let vault = noVault + "-vault"
    #expect(FileManager.default.createFile(atPath: vault, contents: Data([1])))
    defer { try? FileManager.default.removeItem(atPath: vault) }
    #expect(try DeviceSecret.get(vaultFile: vault, service: Self.service, useEnclave: useEnclave) == first)
    #expect(stored(useEnclave ? "se2" : "kc") != nil)
    #expect(stored(useEnclave ? "kc" : "se2") == nil)
  }

  /// Several first calls at once must agree on one secret; otherwise a vault created with one of them would not
  /// open with the other (the F-10 finding of the 2026-12-09 review).
  @Test func concurrentFirstCallsAgree() throws {
    for _ in 0..<5 {
      reset()
      let results = Results()
      DispatchQueue.concurrentPerform(iterations: 8) { _ in
        results.append(Result { try secret() })
      }
      let secrets = try results.all.map { try $0.get() }
      #expect(secrets.count == 8)
      #expect(Set(secrets).count == 1)
    }
    reset()
  }
}

private final class Results: @unchecked Sendable {
  private let lock = NSLock()
  private var items: [Result<Data, Error>] = []

  func append(_ item: Result<Data, Error>) {
    lock.lock()
    items.append(item)
    lock.unlock()
  }

  var all: [Result<Data, Error>] {
    lock.lock()
    defer { lock.unlock() }
    return items
  }
}
