import Foundation

let args = CommandLine.arguments
let vault = try Vault.withFile(path: args[2], config: VaultConfig(deviceSecret: Data(repeating: 42, count: 32), minUnlockMs: 0))
let pin = Data("482915".utf8)
let expected = Profile(secret: Data([0, 128, 255]), settings: Data(args[3].utf8))
if args[1] == "write" {
    let config = CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1), maxAttempts: 0)
    try vault.create(config: config, primaryPin: pin, profile: expected).wipe()
} else {
    let profile = try vault.unlock(pin: pin).profile()
    precondition(profile.secret == expected.secret && profile.settings == expected.settings)
}
