// Swift side of tests/host-bindings/run.sh: what only the generated Swift code can get wrong. Runs on macOS.
import Foundation

@_silgen_name("spy_start") func spyStart(_ value: UnsafePointer<UInt8>, _ count: Int)
@_silgen_name("spy_stop") func spyStop() -> Int32

final class Storage: VaultStorage, @unchecked Sendable {
    var data: Data?
    func load() throws -> Data? { data }
    func store(bytes: Data) throws { data = bytes }
    func delete() throws { data = nil }
}

func expect(_ condition: Bool, _ message: String) {
    if !condition {
        print("Swift bindings: \(message)")
        exit(1)
    }
}

/// Heap blocks that `call` frees with `value` still inside.
func freed<T>(_ value: Data, during call: () throws -> T) rethrows -> (T, Int32) {
    let copy = UnsafeMutablePointer<UInt8>.allocate(capacity: value.count)
    value.copyBytes(to: copy, count: value.count)
    spyStart(copy, value.count)
    let result = try call()
    let count = spyStop()
    copy.deallocate()
    return (result, count)
}

let config = VaultConfig(minUnlockMs: 0, allowWithoutDeviceSecret: true)
let fast = CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1))
// Longer than the 15 bytes that Swift keeps inline, and the profile outgrows the first argument buffer.
let pin = Data("482915-long-enough-for-the-heap".utf8)
let secret = Data("abandon ability able about above absent absorb abstract".utf8)
let profile = Profile(secret: secret, settings: Data(repeating: 0x20, count: 3000))

// The spy works: a block freed as it is counts.
let (_, control) = freed(secret) {
    let block = malloc(secret.count)!
    secret.copyBytes(to: block.assumingMemoryBound(to: UInt8.self), count: secret.count)
    free(block)
}
expect(control == 1, "the check itself does not work (\(control))")

let vault = try Vault.withStorage(storage: Storage(), config: config)
_ = try vault.create(config: fast, primaryPin: pin, profile: profile)
let (session, pinCopies) = try freed(pin) { try vault.unlock(pin: pin) }
expect(pinCopies == 0, "unlock freed \(pinCopies) blocks with the PIN inside")
let (_, savedCopies) = try freed(secret) { try session.save(profile: profile) }
expect(savedCopies == 0, "save freed \(savedCopies) blocks with the secret inside")
let (opened, readCopies) = try freed(secret) { try session.profile() }
expect(opened.secret == secret && opened.settings == profile.settings, "the profile changed on its way")
expect(readCopies == 0, "profile() freed \(readCopies) blocks with the secret inside")

try vault.delete()
expect(try !vault.isInitialized(), "delete left the vault in the app's storage")

let deviceSecret = Data((0..<32).map { $0 ^ 0x5A })
let (_, configCopies) = try freed(deviceSecret) {
    try Vault.withStorage(storage: Storage(), config: VaultConfig(deviceSecret: deviceSecret))
}
expect(configCopies == 0, "withStorage freed \(configCopies) blocks with the device secret inside")

expect("\(profile)" == "Profile(secret: \(secret.count) bytes, settings: 3000 bytes)", "\(profile)")
print("Swift bindings: ok")
