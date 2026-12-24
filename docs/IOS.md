# Swift integration example

[← All documentation](README.md)

> **For:** iOS developers. **You get:** a runnable test that opens, switches, saves and locks a vault.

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

The example omits UI, device-secret provisioning and recovery. A simulator run does not establish
physical device behavior.
