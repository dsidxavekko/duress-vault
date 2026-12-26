# Swift integration example

[← All documentation](README.md)

> **For:** iOS developers. **You get:** a runnable test that opens, switches, saves and locks a vault, and a second one
> that [moves an existing wallet](#move-an-existing-wallet) into a vault and recovers from a lost device key.

The [executable example](../ios/Tests/DuressTests/IntegrationExample.swift) uses the public
`Duress` module and a temporary file. It demonstrates the session lifecycle for v1. All PINs,
secrets and reduced costs in the test are synthetic. For a real app, follow the
[integration checklist](INTEGRATION.md) and [setup guide](GETTING-STARTED.md).

## Run the example

Use a source checkout containing [PR #37](https://github.com/dsidxavekko/duress-vault/pull/37).
Releases before alpha.9 predate this example. On a Mac with the [iOS prerequisites](DEVELOPMENT.md#development-environment),
start in the repository root.

```bash
tools/duress doctor --platform ios
scripts/build-ios.sh
xcrun simctl list devices available
```

Open `ios/Package.swift` in Xcode, select an iPhone simulator and run `IntegrationExample` in
the test navigator. Alternatively, set `SIMULATOR` to the UDID from the last command and run this
from the repository root.

```bash
(cd ios && xcodebuild test -scheme Duress -destination "id=$SIMULATOR" \
  -derivedDataPath DerivedData -only-testing:DuressTests/IntegrationExample)
```

Look for `testSwitchLockAndReopen` and one executed test with zero failures. If the test is missing,
check the selected source revision and scheme. If the module is missing, check that the build created
both `ios/DuressFFI.xcframework` and `ios/Sources/Duress/duress_ffi.swift`.

To verify a packaged ZIP in a separate project, run the [Swift consumer](VALIDATION.md#test-a-clean-installation).
Its native file-length assertion checks package loading. The session test below covers app behavior.

## Follow one session

1. **Provision once.** The test creates a vault and a second profile, then wipes the admin handle.
   An app should put the file in a private directory excluded from backup and supply its persistent
   device secret on every open. Use the normal KDF and delay settings. Take the device-secret recipe
   and its fixed point from [INTEGRATION.md](INTEGRATION.md#1-device-secret-r13), not a key pair of
   your own. See the separate
   [Keychain and Secure Enclave tests](../ios/Tests/DuressTests/DuressTests.swift).
2. **Open the same file.** Keep one `AppVault` actor for the app. It serializes blocking calls
   away from the main actor. The UI can await `unlock(pin:)` and then `settings()` through the same
   interface for every profile. A new attempt wipes the previous session before it can fail.
   The actor keeps no `Vault` and no device secret: every attempt fetches the secret, builds a `Vault` and wipes it,
   so a locked app holds no keys that allow offline guessing ([INTEGRATION.md §2](INTEGRATION.md#2-what-to-store-and-where)).
3. **Save only the changed field.** The example calls `setSettings`, switches profiles and checks
   that the other settings are unchanged. Reopening the file verifies that the edit persisted.
4. **Lock explicitly.** Await `lock()` when leaving the unlocked state, also when the scene phase becomes `background`
   and after an idle time, by the same rule in every profile ([INTEGRATION.md §3](INTEGRATION.md#3-ui-behaviour-r14)).
   If an unlock is still running then, wipe the session it returns. Clear the app's own UI
   state and copies of profile data separately. Wiping the handle cannot clear copies already
   returned to Swift. The test checks that a locked actor rejects writes.

**Privacy manifest.** The Swift package contains `PrivacyInfo.xcprivacy`, which declares file metadata access
(`NSPrivacyAccessedAPICategoryFileTimestamp`, reason C617.1). The Dart package cannot carry one: a Flutter app adds this
entry to its own `PrivacyInfo.xcprivacy`.

This first example omits UI, device-secret provisioning and recovery; the next section covers the last two. A simulator
run does not establish physical device behavior.

## Move an existing wallet

[MigrationExample.swift](../ios/Tests/DuressTests/MigrationExample.swift) is for an app that already keeps one wallet
behind a PIN, for example in a Keychain item. Run it like the first example, with
`-only-testing:DuressTests/MigrationExample` (six tests). The old wallet and the device key are fakes in memory, so the
tests can lose the key or make a read fail. Create one `MigratingWallet` when the app starts and keep it until the app ends: it
remembers in memory that it moved the wallet in this run. A new one for each unlock would delete the old wallet before a
restart has shown that the device key survives. The rules are those of [ANDROID.md §9](ANDROID.md#9-existing-users).

**What your app supplies**

| Protocol | In your app |
| --- | --- |
| `OldWallet` | Your present PIN check and storage. `exists()` must throw when the Keychain read fails with anything but `errSecItemNotFound`. An error taken for "no wallet" would start the first-launch setup over a real one. Keep your limit on wrong PINs: until the move, the old code checks the PIN |
| `DeviceKey` | `DeviceSecret` from the demo's [AppDelegate.swift](../demo/flutter/ios/Runner/AppDelegate.swift), with the Secure Enclave or, without one, the Keychain. Copy it with its fixed point, and throw `DeviceKeyMissing` for its `KeyMissing` |
| `costs`, `minUnlockMs` | The defaults of `CreateConfig` and `VaultConfig`. The low values in the tests are for tests only |

**The move**

1. The first unlock with the right PIN opens the old wallet and creates the vault with the same PIN and secret. Face ID gives
   no PIN, so a biometric unlock moves nothing. Every prompt that takes the PIN calls the same `unlock(pin:)`.
2. The example fetches the device secret again, opens the file through a new `Vault` and compares the secret. The old
   wallet stays.
3. After the next launch, the first unlock through the vault compares both secrets once more and deletes the old wallet.
   If that fails, the user still gets in, and the next unlock tries again.
4. Until `oldWalletIsGone()` is true, do not offer decoys, panic PINs, auto-wipe or a PIN change, and do not turn on
   Face ID or bind it again. The old wallet would
   still open with its PIN after a panic.

If the app is killed at any point, either the old wallet is still complete or the vault has already opened after a
restart. An old decoy cannot be moved this way; see [ANDROID.md §9](ANDROID.md#9-existing-users) for the two choices.

**When the vault does not open**

| What happens | What the app does |
| --- | --- |
| `InvalidPin` | Wrong PIN. Nothing else to do |
| Any Keychain or enclave error except a missing key | Keep the file and the key, say "Try again, or restart the phone", offer no reset |
| `DeviceKeyMissing`, the first time | The same. Ask the user to restart the phone |
| `DeviceKeyMissing` after a restart, old wallet still there | `discardUnreadableVault()`, then `unlock(pin:)` moves the old wallet again |
| `DeviceKeyMissing` after a restart, old wallet gone | Ask for the recovery phrase and check it first. Then `discardUnreadableVault()` and `setUp(secret:pin:)`. Decoys and panic PINs are lost and have to be set up again |
| `Corrupt` | Not a wrong PIN: the file is damaged or belongs to another device key. Offer the restore from the recovery phrase; the example does not delete such a file |

`discardUnreadableVault()` refuses while the device key can be read. It deletes through `Vault.delete()`, which keeps the
lock file. The way back after a panic is a different one, because the vault still opens then:
[INTEGRATION.md §6](INTEGRATION.md#after-a-panic).

Keychain items stay when the user deletes the app, and the vault file does not. After a reinstall the example therefore
finds either nothing, and runs the first launch, or an old wallet that was never deleted, and moves it again.

**Not covered:** your real Keychain code, SDK databases of the old wallet, and a physical iPhone. Test an update from the
released version of your app on a device before you ship it.
