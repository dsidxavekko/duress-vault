# Instructions for coding agents: integrating duress-vault into a wallet

[← All documentation](README.md)

> **For:** AI coding agents, and the people who hand them the task. **You get:** rules, the decisions to ask the
> human about, a plan and a definition of done.

For a fresh clone, start with the [first conversation](../AGENTS.md) and the
[walkthrough](AI-INTEGRATION.md). The phases below apply when integrating a wallet.
Editing documentation alone does not require running a wallet integration.

This file is for an AI coding assistant that a wallet team asks to
integrate duress-vault. Keep the library checkout available so the assistant can resolve links
and run the tools. Point it to this file by path. Preserve the target app's own instructions.

If your assistant supports skills, you can copy the instructions into a `SKILL.md` in its skills
folder, with front matter fields `name: duress-vault` and
`description: Integrate the duress-vault PIN vault into this wallet`. Point relative links
back to the library checkout before using the copy.

The library is easy to call. Integrations go wrong **outside** it: a settings flag, a file name, a Keystore alias, a
screen that differs between profiles, a fingerprint that opens the real wallet. Your job is mostly to find and close
those, and to prove it.

## Read first

1. [SPEC.md](SPEC.md) §1–3 and §10 (what the vault promises, and what it leaves to the app).
2. [GETTING-STARTED.md](GETTING-STARTED.md) (calls, in Kotlin, Swift and Dart) and [API.md](API.md) (errors).
3. [INTEGRATION.md](INTEGRATION.md) (the checklist the result is judged by).
4. The platform guide: [ANDROID.md](ANDROID.md) for native Android; the Flutter demo (`demo/flutter`) for Flutter;
   GETTING-STARTED.md §4 for iOS.
5. The wallet's own `AGENTS.md` or similar agent rules, `CONTRIBUTING.md` and security notes. Their rules about commits,
   dependencies, builds and languages win over this file.

## Rules

Never:

- store anything that depends on the open profile outside the vault and its blob files: no `isDecoy`,
  `duressEnabled`, "last opened profile", number of PINs or decoy address in preferences, DataStore, a database, a
  file name, a Keystore/Keychain alias, logs, analytics or crash reports;
- try PINs in two places ("real first, then decoy"), check a PIN on its N-th digit, or show different errors or
  timings for different outcomes;
- let biometrics open the real wallet while a decoy exists, or hide or refuse the biometric switch in a decoy: a
  setting that works in a wallet without a decoy and not in a decoy reveals the decoy;
- keep a seed, a session or a `Vault` after the wallet locks, cache a seed outside the open session to save the 750 ms
  unlock time, or lower `minUnlockMs`/the KDF parameters;
- generate a device key while a vault file exists, or treat a passing Keystore/Keychain error as a lost key;
- delete `<name>.lock`, or delete files because the open session cannot name them: they may belong to a real wallet;
- turn on panic PINs or auto-wipe (`maxAttempts`) on your own: both destroy the real wallet on purpose;
- delete an existing user's wallet data without a migration that has been tested;
- weaken the app's existing checks (self-tests, allow-lists, dependency verification) to make your change pass:
  extend them with a reason instead;
- mark the work done before the checks in [Definition of done](#definition-of-done) pass.

Always:

- run every vault call off the UI thread, pass PINs as bytes and wipe them; `wipe()` every `Session` and `Admin` and
  release every `Vault`;
- lock the app when it goes to the background and after an idle time, by the same rule in every profile;
- at a PIN prompt inside an open wallet, go to the lock screen when the PIN opens any other profile. That prompt can
  trigger a panic, so "wrong PIN" and staying in the open wallet is the worst answer (INTEGRATION.md §3);
- refuse a panic PIN that is a typing error away from the real or a decoy PIN (INTEGRATION.md §3);
- compare every screen with an install that has no decoy, not only with the real profile;
- keep the app's public interfaces (the PIN/seed store, the screens) and replace the implementation behind them;
- write tests next to the code you change, and keep the existing ones, rewritten for the new layout.

## Stop and ask the human

These are product decisions. Present the options with your recommendation, then wait.

1. **Existing users with an old decoy or hidden wallet** (if the app had one): delete it during the migration and
   ask the user to set it up again, or keep it working through the old code until the user moves it. An automatic
   move is impossible: it needs two PINs at once.
2. **Where management lives** (GETTING-STARTED.md §5): no management screen after setup, a management code, or a plain
   PIN prompt that reveals a decoy. This includes "Change PIN" and auto-wipe. Name the cost of each option.
3. **Panic PIN:** offer it or not. It is only honest if nothing of the real wallet stays readable after a panic,
   which may mean that widgets, alerts and scheduled work show nothing while the app is locked. Ask **what the wallet
   holds that the seed does not restore** (Lightning channels, ecash, imported keys, multisig descriptors): a panic or
   auto-wipe destroys it for good. If there is any, it needs a separate confirmed backup, or neither feature is offered.
   If a panic PIN or auto-wipe is offered, the app first makes the user enter some words of the recovery phrase
   (INTEGRATION.md §6).
4. **Biometrics:** the same switch in every profile, bound to the profile that is open (recommended), or no biometrics
   in the app at all. "Off while a decoy exists" is not an option: it shows the decoy.
5. **How decoys get their seed:** a BIP-85 child of the real seed (one backup restores both) or an independent seed
   (shown once, needs its own backup).
6. **Auto-wipe:** off (recommended with decoys), or on. Typing errors add up while a decoy is in use, and an attacker
   can detect a decoy with it (INTEGRATION.md §6).
7. **New dependencies**, if the wallet's rules require approval for anything that touches keys.

## Plan

Report back to the human after phase 0, then work through the phases in order. After each phase, build and run the
tests the phase names.

**Phase 0 — survey (no code).** Find, and list with file paths: the PIN/seed interface the UI calls; how the app
knows which wallet is open; every per-wallet file, preference, database and Keystore/Keychain key; what runs while the
app is locked; how wrong PINs are limited; R8/ProGuard; the app's backup rules; existing users and formats. Run the
[baseline scan](AI-INTEGRATION.md#record-the-baseline) on the untouched app and keep the grouped
result for comparison. Write a short integration plan with the decisions from the list above.

**Phase 1 — dependency.** Add the verified release package (checksums and `gh attestation verify` with the tag, as in
GETTING-STARTED.md §3), JNA on Android,
R8 keep rules if the package does not carry them, the dependency-verification entry, and any allow-list entry the
app keeps. Build debug and, if allowed, release.

**Phase 2 — device secret and vault file.** Hardware-backed device secret with a neutral alias, whose key is generated
only while no vault file exists (test it with a Keystore that fails once: the key must survive); one neutral vault
path in storage that is excluded from OS backups; created with the first wallet, even without a decoy. If the app
implements `VaultStorage` itself, add an instrumented test that runs `checkStorage` on a new, empty location of the
same kind and fails on any `failed` outcome (API.md, Checking an implementation).

**Phase 3 — slot layout.** Decide `secret` and `settings` per profile (ANDROID.md §3): a kind marker inside
`settings`, decoy bookkeeping inside the real profile's settings, decoys without files of their own.

**Phase 4 — the PIN class.** One implementation of the existing interface on top of `unlock`/`openAdmin`
(ANDROID.md §4 has the mapping table). Instrumented tests for the four outcomes, restarts, attempt counting, and a decoy
PIN and a panic PIN at a prompt inside the open wallet (both end on the lock screen).

**Phase 5 — per-profile data.** Put small per-wallet preferences into the slot's `settings`; move every larger
per-wallet file of a decoy to `blobName`/`blobKey`; make sure unlocking alone writes nothing outside the vault; remove
per-profile Keystore aliases and preference names; background features work the same in every profile and show nothing
while the app is locked. Tests: stores keep wallets apart; removing one decoy leaves none of its files behind and all
files of the other profiles in place.

**Phase 6 — biometrics.** As decided: bound to the profile that is open, moved to the decoy when one is created
(ANDROID.md §6). Test that the settings of a decoy and of an install without a decoy are identical.

**Phase 7 — migration** of existing users, as decided. Open the new vault once and compare the secret before the old
copy is deleted. Test with files of the old format, and with the app stopped in between.

**Phase 8 — UI.** What the decisions require (a message after migration, the management entry point), locking in the
background, one fixed text for `Io` on the lock screen, and "Erase this wallet and set up again" in every profile
(INTEGRATION.md §6).
Translations if the app has them, in its existing terminology.

**Phase 9 — checks** (next section), then the report.

## Definition of done

- [ ] The app's own tests pass (unit, instrumented on an emulator or device, screenshots if the app has them).
- [ ] The static scan shows no finding that is not either fixed or confirmed as a false positive with a reason
      (compare with the phase 0 output).
- [ ] On a device or emulator: real PIN, decoy PIN and a wrong PIN, each after a restart; the decoy's screens and
      settings look like those of an install without a decoy; the app locks in the background; removing the decoy; a
      file listing of the app's data with and without a decoy.
- [ ] Flutter and native Android apps: the PIN scenario and the timing check pass (`package:duress`, or `io.duress.check`
      in the AAR, [ANDROID.md](ANDROID.md#scripted-checks-in-instrumented-tests)), and `duress_check.py --all
      --device-report` joins them with the scan into one PASS. Native iOS apps have no such package: cover the same steps
      with XCTest and report that coverage separately.
- [ ] A release build with R8 starts and unlocks (if the project's rules allow building it).

## Report

End with a short report for the human:

- what changed, by phase, with the main files;
- the decisions taken and who took them;
- the checks run and their results (paste the scan summary and test counts);
- what is not done or not verified (for example: no physical device, release build not built, panic PIN not
  offered), and the known gaps of this integration.

## Lessons from earlier integrations

- The session never says which profile opened. An app that has to know learns it from a marker it stored in that
  slot's settings, and nowhere else.
- In released v1 packages only the real PIN opens `Admin`, so a decoy cannot change its own PIN (SPEC §10.5). A "Change
  PIN" that fails only in a decoy reveals it: treat it as a management function (decision 2). Do not add a call that
  re-encrypts the decoy's slot directly, it would break the panic PIN. Keep the
  [v2 preview](API.md#experimental-v2) out of v1 integrations.
- The library keeps a lock file next to the vault (`<name>.lock`). Tests that list the folder must allow it, and a
  reset must not delete it.
- Existing tests often assert the old layout (a decoy folder, a suffix). Rewrite them to assert the new promise
  (no file of the decoy's own, same vault size), do not delete them.
- Static scanners may flag names that only an identifier carries (`decoyStorage()`). Check the value, then mark them.
- Release builds with R8 break JNA without keep rules; debug builds hide this.
- Jetpack Compose never sets `IME_FLAG_NO_PERSONALIZED_LEARNING`, even for password fields. Wrap PIN, password and
  seed fields in the interceptor from INTEGRATION.md §3; `pin-keyboard` fails the scan until you do.
