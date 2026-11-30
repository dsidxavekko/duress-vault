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
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    guard let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "DuressDeviceSecret") else { return }
    let channel = FlutterMethodChannel(name: "duress/device", binaryMessenger: registrar.messenger())
    channel.setMethodCallHandler { call, result in
      guard call.method == "deviceSecret" else { return result(FlutterMethodNotImplemented) }
      do {
        result(FlutterStandardTypedData(bytes: try DeviceSecret.get()))
      } catch {
        result(FlutterError(code: "device_secret", message: "\(error)", details: nil))
      }
    }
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

  static func get() throws -> Data {
    if SecureEnclave.isAvailable {
      let key: SecureEnclave.P256.KeyAgreement.PrivateKey
      if let blob = try load(account: "se") {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
      } else {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        try save(key.dataRepresentation, account: "se")
      }
      let shared = try key.sharedSecretFromKeyAgreement(with: appPublicKey)
      return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: info, outputByteCount: 32)
        .withUnsafeBytes { Data($0) }
    }
    if let existing = try load(account: "kc") { return existing }
    var bytes = Data(count: 32)
    let status = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
    guard status == errSecSuccess else { throw KeychainError(status: status) }
    try save(bytes, account: "kc")
    return bytes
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

  private static func save(_ data: Data, account: String) throws {
    var q = query(account)
    q[kSecValueData as String] = data
    q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(q as CFDictionary, nil)
    guard status == errSecSuccess else { throw KeychainError(status: status) }
  }
}
