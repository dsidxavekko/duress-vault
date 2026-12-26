# Duress demo (Flutter)

One PIN screen, three PINs — the flow a wallet would ship:

| PIN | Opens | Side effect |
| --- | --- | --- |
| Real PIN | Real wallet | — |
| Duress PIN | Decoy wallet (looks identical) | — |
| Panic PIN | The same decoy | Real wallet silently overwritten with random bytes |

**Demo only:** a "wallet" is a name and a made-up balance — no keys, no network.

**Do not copy the setup screen.** The demo asks for a panic PIN at once, because there is nothing to lose. A wallet
keeps the panic PIN off by default and adds one only after a warning about the legal risk and a check of some words of
the real recovery phrase ([INTEGRATION.md §6](../../docs/INTEGRATION.md)). Without a backup the first panic, or a panic
PIN typed by mistake, destroys the money.

The vault is bound to the phone with a device secret from the platform — Android Keystore (StrongBox when
available) in `MainActivity.kt`, iOS Secure Enclave (Keychain fallback) in `AppDelegate.swift` — passed over the
`duress/device` method channel. A copied vault file does not open, or brute-force, anywhere else. A key is
generated only while no vault file exists; an error that may pass says "try again" and deletes nothing.

| Setup | Lock | Duress PIN | Real PIN | Panic PIN | Real PIN after panic |
| --- | --- | --- | --- | --- | --- |
| ![](../../docs/demo/demo-1-setup.png) | ![](../../docs/demo/demo-2-lock.png) | ![](../../docs/demo/demo-3-duress-pin.png) | ![](../../docs/demo/demo-4-real-pin.png) | ![](../../docs/demo/demo-5-panic-pin.png) | ![](../../docs/demo/demo-6-real-pin-after-panic.png) |

## Run

The app uses the `duress` Dart package (`../../dart/duress`), whose build hook picks the prebuilt native
library for the target. Build them first, from the repository root:

```bash
scripts/build-android.sh
```

```bash
scripts/build-ios.sh
```

```bash
LANGUAGES=dart scripts/gen-bindings.sh
```

Then:

```bash
flutter run
```

End-to-end test (setup → duress → wrong → real → panic → real PIN rejected → file does not open without the
device secret) on a device, emulator or simulator:

```bash
flutter test integration_test -d <device-id>
```

On phones where adb cannot install apps (e.g. HyperOS without a Mi account) the same test can run as an on-device
instrumentation — see `android/app/src/androidTest/.../MainActivityTest.java`.

## What it shows

- Vault work (Argon2id, 64 MiB) runs in a background isolate; the UI never freezes.
- Unlock never reveals which profile opened: the wallet screen is identical for all profiles.
- PIN entry needs a manual "Unlock" (PIN length reveals nothing) and keyboard learning/suggestions are off.
- The wallet locks when the app leaves the screen and after two minutes without a touch. The rule is the same for
  every profile. An unlock that is still running is dropped, and a PIN typed halfway is gone, also for "undo".
- PINs must have at least 6 digits (`docs/SPEC.md` §10.2). Every new PIN is typed twice, and the panic PIN must be at
  least three typing errors away from the real and the duress PIN and share no beginning with them (`checkPins` of the library).
- Both encoded profiles must fit before creation. The demo builds all three PINs in a temporary vault in the
  same directory and renames it into place only after setup succeeds. If setup stops early, the demo asks
  before discarding the unfinished file. This assumes a single setup writer and does not repair earlier vaults.
- "Reset demo" asks first, then deletes the vault and after it the device key, so older copies of the file stay closed.
- The vault file has a neutral name (`c7`) in the app support directory.
