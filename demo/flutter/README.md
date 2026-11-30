# Duress demo (Flutter)

One PIN screen, three PINs — the flow a wallet would ship:

| PIN | Opens | Side effect |
| --- | --- | --- |
| Real PIN | Real wallet | — |
| Duress PIN | Decoy wallet (looks identical) | — |
| Panic PIN | The same decoy | Real wallet silently overwritten with random bytes |

**Demo only:** a "wallet" is a name and a made-up balance — no keys, no network. The device secret
(Android Keystore / Secure Enclave, see `docs/INTEGRATION.md`) is not wired in.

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

End-to-end test (setup → duress → wrong → real → panic → real PIN rejected) on a device, emulator or simulator:

```bash
flutter test integration_test -d <device-id>
```

## What it shows

- Vault work (Argon2id, 64 MiB) runs in a background isolate; the UI never freezes.
- Unlock never reveals which profile opened: the wallet screen is identical for all profiles.
- PIN entry needs a manual "Unlock" (PIN length reveals nothing) and keyboard learning/suggestions are off.
- The vault file has a neutral name (`c7`) in the app support directory.
