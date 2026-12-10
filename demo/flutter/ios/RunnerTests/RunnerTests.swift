import Foundation
import Security
import Testing

@testable import Runner

/// The device-secret recipe in AppDelegate.swift (docs/INTEGRATION.md §1). Runs in the demo app as host, so the
/// Keychain has the app's entitlements. Serialized: both tests delete and recreate the same Keychain items.
@Suite(.serialized)
struct DeviceSecretTests {

  /// Removes the recipe's Keychain items, so the next `DeviceSecret.get()` is a first call.
  private func reset() {
    for account in ["se", "kc"] {
      let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "c7",
        kSecAttrAccount as String: account,
      ]
      SecItemDelete(query as CFDictionary)
    }
  }

  @Test func secretIsStableAcrossCalls() throws {
    reset()
    defer { reset() }
    let first = try DeviceSecret.get()
    #expect(first.count == 32)
    #expect(try DeviceSecret.get() == first)
  }

  /// Several first calls at once must agree on one secret; otherwise a vault created with one of them would not
  /// open with the other (the F-10 finding of the 2026-12-09 review).
  @Test func concurrentFirstCallsAgree() throws {
    for _ in 0..<5 {
      reset()
      let results = Results()
      DispatchQueue.concurrentPerform(iterations: 8) { _ in
        results.append(Result { try DeviceSecret.get() })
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
