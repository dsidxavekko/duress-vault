# Swift integration example

The [executable example](../ios/Tests/DuressTests/IntegrationExample.swift) uses the public
`Duress` module and a temporary file. It demonstrates the session lifecycle for v1. All PINs,
secrets and reduced costs in the test are synthetic. For a real app, follow the
[integration checklist](INTEGRATION.md) and [setup guide](GETTING-STARTED.md).

## Run the example

From a source checkout on a Mac with the iOS build prerequisites in [Development](DEVELOPMENT.md),
run `scripts/build-ios.sh` to generate the Swift bindings and XCFramework. Open `ios/Package.swift`
in Xcode, choose an iOS simulator and run `IntegrationExample` in the test navigator. From the
`ios` folder, you can also run the test with an available simulator ID.

```bash
xcrun simctl list devices available
xcodebuild test -scheme Duress -destination "id=$SIMULATOR" -only-testing:DuressTests/IntegrationExample
```

Set `SIMULATOR` to the chosen device ID first. The regular iOS test job includes this test.

## Follow one session

1. **Provision once.** The test creates a vault and a second profile, then wipes the admin handle.
   An app should put the file in a private directory excluded from backup and supply its persistent
   device secret on every open. Use the normal KDF and delay settings. See the separate
   [Keychain and Secure Enclave tests](../ios/Tests/DuressTests/DuressTests.swift).
2. **Open the same file.** Keep one `AppVault` actor for the app. It serializes blocking calls
   away from the main actor. The UI can await `unlock(pin:)` and then `settings()` through the same
   interface for every profile. A new attempt wipes the previous session before it can fail.
3. **Save only the changed field.** The example calls `setSettings`, switches profiles and checks
   that the other settings are unchanged. Reopening the file verifies that the edit persisted.
4. **Lock explicitly.** Await `lock()` when leaving the unlocked state. Clear the app's own UI
   state and copies of profile data separately. Wiping the handle cannot clear copies already
   returned to Swift. The test checks that a locked actor rejects writes.

The example omits UI, device-secret provisioning and recovery. A simulator run does not establish
physical device behavior.
