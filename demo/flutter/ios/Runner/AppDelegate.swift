import CryptoKit
import Flutter
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    SnapshotCover.install()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    guard let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "DuressDeviceSecret") else { return }
    let channel = FlutterMethodChannel(name: "duress/device", binaryMessenger: registrar.messenger())
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "deviceSecret":
        guard let vault = call.arguments as? String else {
          return result(FlutterError(code: "device_secret", message: "path expected", details: nil))
        }
        do {
          result(FlutterStandardTypedData(bytes: try DeviceSecret.get(vaultFile: vault)))
        } catch is DeviceSecret.EarlierRecipe {
          result(FlutterError(code: "device_secret_outdated", message: nil, details: nil))
        } catch is DeviceSecret.KeyMissing {
          result(FlutterError(code: "device_secret_missing", message: nil, details: nil))
        } catch {
          result(FlutterError(code: "device_secret", message: "\(error)", details: nil))
        }
      case "deleteDeviceSecret":
        do {
          try DeviceSecret.delete()
          result(nil)
        } catch {
          result(FlutterError(code: "device_secret", message: "\(error)", details: nil))
        }
      case "excludeFromBackup", "isExcludedFromBackup":
        guard let path = call.arguments as? String else {
          return result(FlutterError(code: "backup", message: "path expected", details: nil))
        }
        do {
          result(call.method == "excludeFromBackup" ? try Backup.exclude(path) : try Backup.isExcluded(path))
        } catch {
          result(FlutterError(code: "backup", message: "\(error)", details: nil))
        }
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}

/// Keeps a directory out of iCloud and Finder/iTunes backups (docs/INTEGRATION.md §4). The vault is excluded through
/// its directory, because the library replaces the file itself by rename on every write and a per-file flag would
/// not survive that.
enum Backup {
  static func exclude(_ path: String) throws -> Bool? {
    var url = URL(fileURLWithPath: path, isDirectory: true)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try url.setResourceValues(values)
    return nil
  }

  static func isExcluded(_ path: String) throws -> Bool {
    try URL(fileURLWithPath: path).resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup ?? false
  }
}

/// Covers every window with a blur while the app is inactive, so the app switcher never keeps a snapshot of the
/// wallet that was open (docs/INTEGRATION.md §3). Uses scene notifications rather than overriding
/// FlutterSceneDelegate, so Flutter's own lifecycle handling stays untouched.
enum SnapshotCover {
  private static let tag = 0x0c7

  static func install() {
    let center = NotificationCenter.default
    center.addObserver(forName: UIScene.willDeactivateNotification, object: nil, queue: .main) { note in
      for window in windows(note) where window.viewWithTag(tag) == nil {
        let cover = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
        cover.frame = window.bounds
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cover.tag = tag
        window.addSubview(cover)
      }
    }
    center.addObserver(forName: UIScene.didActivateNotification, object: nil, queue: .main) { note in
      windows(note).forEach { $0.viewWithTag(tag)?.removeFromSuperview() }
    }
  }

  private static func windows(_ note: Notification) -> [UIWindow] {
    (note.object as? UIWindowScene)?.windows ?? []
  }
}

/// 32-byte device secret for the vault (docs/INTEGRATION.md §1). With a Secure Enclave: ECDH between an enclave
/// P-256 key and a fixed point, then HKDF. The enclave key's handle (`dataRepresentation`) is stored in the
/// Keychain and works only in the enclave that made it, but it contains the key's PUBLIC half in clear. ECDH needs
/// only one of the two private halves, so the private half of the fixed point must not exist (see `appPoint`).
/// Without an enclave: 32 random bytes in the Keychain, which anyone who can extract the item can use elsewhere.
/// Both Keychain items are `WhenUnlockedThisDeviceOnly`: not in backups, not on another device.
enum DeviceSecret {
  private static let defaultService = "c7"  // neutral: nothing about duress or profiles
  private static let info = Data("duress/v1/device-secret".utf8)

  /// Account of the enclave key's handle. Earlier versions of this recipe used the account "se" with a peer point
  /// whose private half was known. That key is never used, and only a reset deletes it: no PIN can open a vault made with
  /// it, so the app says so before it asks for one, and asks before it deletes anything (docs/INTEGRATION.md §1).
  private static let enclaveAccount = "se2"

  /// The fixed peer point, uncompressed (X9.63). Nobody knows its private half, because x is a hash:
  /// x = SHA-256("duress/v1/device-secret/app-point" || i) for the first byte i = 0, 1, 2, ... that gives a point on
  /// P-256 (it is i = 1), with the even y. Never replace it with the public half of a generated key pair.
  /// `RunnerTests` derives it again.
  static let appPoint = Data([
    0x04,
    0xf6, 0xcd, 0x38, 0x04, 0x06, 0xdc, 0xa5, 0x62, 0xf2, 0x73, 0xd1, 0x04, 0x8e, 0x6f, 0x1d, 0x28,
    0x02, 0xba, 0x6b, 0xa5, 0x8c, 0x22, 0xb2, 0x44, 0x2a, 0x38, 0x8f, 0xd4, 0xdd, 0xa5, 0x5d, 0x12,
    0xda, 0xca, 0x80, 0x1b, 0x4c, 0xb5, 0xf0, 0xc9, 0x4a, 0xc1, 0xe1, 0xfc, 0x7c, 0x6f, 0x81, 0x3d,
    0x39, 0x1b, 0xc5, 0x67, 0xd0, 0x76, 0x3b, 0xe2, 0x4a, 0x52, 0x78, 0xcb, 0xc3, 0x75, 0x11, 0x7c,
  ])

  /// Serialises first calls in this process: two of them must not both create a key (docs/INTEGRATION.md §1).
  private static let lock = NSLock()

  /// The vault file is there, but only the key of the earlier recipe is.
  struct EarlierRecipe: Error {}

  /// The vault file is there, but the key it was made with is not. A new key could never open it.
  struct KeyMissing: Error {}

  /// A key is made only while there is no `vaultFile`. With the file there and no key, throws `EarlierRecipe` if only the
  /// key of the earlier recipe is left and `KeyMissing` otherwise; a failed Keychain read throws `KeychainError`.
  /// `service` and `useEnclave` are parameters only for the tests: they must not touch the items of an installed app, and
  /// they also run the path without a Secure Enclave.
  static func get(
    vaultFile: String, service: String = defaultService, useEnclave: Bool = SecureEnclave.isAvailable
  ) throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    if useEnclave {
      if FileManager.default.fileExists(atPath: vaultFile), try load(service, enclaveAccount) == nil,
        try load(service, "se") != nil
      {
        throw EarlierRecipe()
      }
      let blob = try loadOrAdd(service, enclaveAccount, vaultFile: vaultFile) {
        try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation
      }
      let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
      let peer = try P256.KeyAgreement.PublicKey(x963Representation: appPoint)
      let shared = try key.sharedSecretFromKeyAgreement(with: peer)
      return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: info, outputByteCount: 32)
        .withUnsafeBytes { Data($0) }
    }
    return try loadOrAdd(service, "kc", vaultFile: vaultFile) {
      var bytes = Data(count: 32)
      let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
      guard status == errSecSuccess else { throw KeychainError(status: status) }
      return bytes
    }
  }

  /// Deletes the device key. Only after the last vault file is gone: no copy of it can be opened afterwards. "se" is the
  /// account of earlier versions of this recipe.
  static func delete(service: String = defaultService) throws {
    lock.lock()
    defer { lock.unlock() }
    for account in [enclaveAccount, "kc", "se"] {
      let status = SecItemDelete(query(service, account) as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }
  }

  /// The stored item, or a new one from `make` if there is none and no `vaultFile` either. If another process stored one
  /// first (`errSecDuplicateItem`), that one is used and the new value is dropped: every caller ends up on the same key.
  private static func loadOrAdd(
    _ service: String, _ account: String, vaultFile: String, make: () throws -> Data
  ) throws -> Data {
    // Looked at before the Keychain: a key is stored before its vault is written, so a vault seen here has a key to load.
    let vaultExists = FileManager.default.fileExists(atPath: vaultFile)
    if let existing = try load(service, account) { return existing }
    if vaultExists { throw KeyMissing() }
    let fresh = try make()
    if try add(fresh, service, account) { return fresh }
    guard let existing = try load(service, account) else { throw KeychainError(status: errSecItemNotFound) }
    return existing
  }

  struct KeychainError: Error { let status: OSStatus }

  private static func query(_ service: String, _ account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
    ]
  }

  private static func load(_ service: String, _ account: String) throws -> Data? {
    var q = query(service, account)
    q[kSecReturnData as String] = true
    var out: AnyObject?
    let status = SecItemCopyMatching(q as CFDictionary, &out)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
    return out as? Data
  }

  /// Adds the item; `false` if one already exists (never overwrites it).
  private static func add(_ data: Data, _ service: String, _ account: String) throws -> Bool {
    var q = query(service, account)
    q[kSecValueData as String] = data
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(q as CFDictionary, nil)
    if status == errSecDuplicateItem { return false }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
    return true
  }
}
