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
        do {
          result(FlutterStandardTypedData(bytes: try DeviceSecret.get()))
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
/// P-256 key and a fixed app public key, then HKDF. The enclave key's handle (`dataRepresentation`) is stored in
/// the Keychain, is device-bound and is useless elsewhere. Without an enclave: 32 random bytes in the Keychain.
/// Both Keychain items are `WhenUnlockedThisDeviceOnly`: not in backups, not on another device.
enum DeviceSecret {
  private static let service = "c7"  // neutral: nothing about duress or profiles
  private static let info = Data("duress/v1/device-secret".utf8)

  /// Fixed app public key. Its private scalar is a public constant on purpose: the secrecy is in the enclave key.
  private static let appPublicKey = try! P256.KeyAgreement.PrivateKey(
    rawRepresentation: Data(repeating: 0x2a, count: 32)
  ).publicKey

  /// Serialises first calls in this process: two of them must not both create a key (docs/INTEGRATION.md §1).
  private static let lock = NSLock()

  static func get() throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    if SecureEnclave.isAvailable {
      let blob = try loadOrAdd(account: "se") { try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation }
      let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
      let shared = try key.sharedSecretFromKeyAgreement(with: appPublicKey)
      return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: info, outputByteCount: 32)
        .withUnsafeBytes { Data($0) }
    }
    return try loadOrAdd(account: "kc") {
      var bytes = Data(count: 32)
      let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
      guard status == errSecSuccess else { throw KeychainError(status: status) }
      return bytes
    }
  }

  /// The stored item, or a new one from `make` if there is none. If another process stored one first
  /// (`errSecDuplicateItem`), that one is used and the new value is dropped: every caller ends up on the same key.
  private static func loadOrAdd(account: String, make: () throws -> Data) throws -> Data {
    if let existing = try load(account: account) { return existing }
    let fresh = try make()
    if try add(fresh, account: account) { return fresh }
    guard let existing = try load(account: account) else { throw KeychainError(status: errSecItemNotFound) }
    return existing
  }

  struct KeychainError: Error { let status: OSStatus }

  private static func query(_ account: String) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
  }

  private static func load(account: String) throws -> Data? {
    var q = query(account)
    q[kSecReturnData as String] = true
    var out: AnyObject?
    let status = SecItemCopyMatching(q as CFDictionary, &out)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
    return out as? Data
  }

  /// Adds the item; `false` if one already exists (never overwrites it).
  private static func add(_ data: Data, account: String) throws -> Bool {
    var q = query(account)
    q[kSecValueData as String] = data
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(q as CFDictionary, nil)
    if status == errSecDuplicateItem { return false }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
    return true
  }
}
