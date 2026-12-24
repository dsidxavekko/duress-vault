# Roadmap

> **For:** wallet teams, funders and contributors. **You get:** what is done, what comes next, and why.
>
> Building, testing and measurements are in [DEVELOPMENT.md](DEVELOPMENT.md).

## Goal: integration a wallet team can trust, in one step

The aim is that a wallet developer can tell their coding agent "integrate duress-vault into our wallet", and the
agent does it correctly — and proves it. That needs more than the library: most leaks we found in existing wallets
were outside the vault (settings flags, file names, UI), so the product is the library **plus** ready-made platform
pieces, UI components, instructions an agent can follow, and automatic checks of the finished integration.

What one prompt cannot replace, and the roadmap does not try to: product decisions that belong to the wallet team
(where decoy management lives, what a decoy shows, how to talk to users about the risk of loss), human review of the
change, and an external audit of the library before it protects real funds.

## The next 12 months (to the end of 2027)

Dates depend on funding (grant applications are in progress) and on feedback from wallet teams; the order does not.

| When | What |
| --- | --- |
| Q1 2027 | Feedback rounds with wallet teams; the Flutter plugin `duress_flutter` (below); publication of the review of existing duress implementations once the disclosure windows close; grant applications |
| Q2 2027 | External audit of the specification, the Rust core and the FFI layer (provisional estimates received, subject to funding and scheduling); fixes and a public report |
| Q3 2027 | Specification v1.0 after the audit; decide whether to release v2 based on review and integration feedback; testing on physical iPhones |
| Q4 2027 | First production integration with a wallet partner; UI components and the agent instructions revised from that integration; thin Kotlin and Swift adapters |

## What the project will not do

- **Hold or move funds, or talk to the network.** duress-vault stores profiles; signing, syncing and broadcasting
  stay in the wallet. The library makes no network connections and has no server or telemetry.
- **Back up vaults or seeds.** Backup is the wallet's job; the guides say what must be in it.
- **Defend against forensic extraction of a seized device or malware on it** (A4, A5 in SPEC Appendix A) in format
  v1. The guides give the practical mitigations (device secret in hardware, turning the phone off).
- **Add a time-based lockout** (SPEC §10.2): delays reveal that a real PIN exists; an optional wipe after N failed
  attempts is the only response.
- **Pick the wallet's product decisions** (where decoy management lives, what a decoy shows); the project gives
  recommended patterns and checks, the wallet team decides.
- **Support platforms nobody asks for.** React Native and desktop wallets come only with a wallet that needs them.

## Now (v0.1.x)

- [x] Reference implementation, specification v0.1, bindings, demo, CI, fuzzing, statistical timing test.
- [x] Guides for wallet teams: [GETTING-STARTED.md](GETTING-STARTED.md), [API.md](API.md),
      [INTEGRATION.md](INTEGRATION.md).
- [x] Release workflow with prebuilt packages, checksums and build provenance (`v0.1.0-alpha.1`, `v0.1.0-alpha.2`
      with the iOS simulator on Intel Macs, `v0.1.0-alpha.3` with the integration checker,
      `v0.1.0-alpha.4` with the audit fixes, R8 rules in the AAR and the checks in Kotlin, `v0.1.0-alpha.5` with
      fixes from a second internal review, `v0.1.0-alpha.6` with fixes from three more reviews and the provenance
      bundle as a release file, `v0.1.0-alpha.7` with the fixes from two independent reviews, and
      `v0.1.0-alpha.8` with session update and demo setup fixes, `v0.1.0-alpha.9` with the cross-process lock
      file for app storage and the first signed tag, `v0.1.0-alpha.10` with conditional saves and storage
      conformance checks, and `v0.1.0-alpha.11` with the fixes from two more reviews, the new iOS device-secret recipe and
      stricter checks).
- [x] Required iOS checks on Intel, the iOS demo daily on Apple Silicon and the Android demo on code changes.
- [x] [V1 compatibility checks](VALIDATION.md#compare-readers-and-writers) for released files, four host languages,
      storage errors and the public Rust API. CI also reports performance against alpha.11.
- [x] [Release rehearsal](VALIDATION.md#rehearse-a-release) with archive verification, size comparisons
      and clean Android, Swift and Dart consumers. These tools are first released in alpha.9.
- [x] Secrets wiped from memory on the Rust side of the bindings, including UniFFI's own copies; guidance for
      wiping the app's copies on each platform ([INTEGRATION.md §2](INTEGRATION.md#2-what-to-store-and-where)).
- [ ] Talk to wallet teams: three teams (two of them Flutter wallets) contacted on 2026-12-02, then
      other wallets. Ask whether they would integrate the library directly or prefer a ready-made plugin (below);
      their answer sets the order of the next milestones.
- [ ] Grant applications (HRF, OpenSats, Spiral, ZCG, MAGIC, OTF) with an external audit as a separate milestone.

## Experimental work

- [x] Prototype [one-way v1 migration and profile PIN rotation](SPEC.md#experimental-v2-profile-pin-rotation)
      in Rust and UniFFI. Released packages through alpha.11 remain v1 only.
- [ ] Review the format, add independent v2 vectors, measure timing and verify migration and recovery
      on mobile before a release decision. Rollback protection remains separate work.

## Next: integration kit

In priority order. 1 and 2 remove most of the risk; 3 and 4 make agent-driven integration practical.

1. **Integration checker** — automatic checks a wallet (or its agent) runs after integrating. Without this, "one
   prompt" would be unsafe.
   - [x] Static scan of the app for traces outside the vault: profile flags in SharedPreferences/UserDefaults, file
     or key names mentioning duress/decoy/hidden, per-profile Keystore/Keychain aliases, vault file not excluded from
     OS backups, PIN fields with keyboard learning on (Flutter, Android layouts, Jetpack Compose, SwiftUI) —
     `tools/duress-check` (see its README for what it does not cover yet).
   - [x] End-to-end scenario on a device: real, duress, panic and wrong PINs; after a panic the real PIN is rejected;
     the app looks the same for every profile — `package:duress/pin_scenario.dart` (15 checks, including the
     app's files and settings outside the vault; the app supplies `unlock`/`lock` callbacks). Flutter first; the
     widget-tree signature and state snapshot helpers move into `duress_flutter` with the plugin. Native Android: the
     same checks in Kotlin in the AAR (`io.duress.check`).
   - [x] App-level timing test (the library's statistical test, run through the app's own unlock path), so the app's
     own work does not undo the library's padding.
   - [x] One clear pass/fail report over all three — `duress_check.py --all --device-report <test output>`, which
     reads the report lines the device parts print (`package:duress/check_report.dart`); an agent does not report
     "done" until it passes. The demo runs it in CI on the Android emulator and the iOS simulator.
2. **Platform adapters** — so wallets stop hand-writing the security-sensitive glue.
   - `duress_flutter`: Flutter plugin with the device secret (Android Keystore/StrongBox, iOS Secure Enclave) built
     in, a neutral file location, backup exclusion, and vault calls off the UI isolate. First, because two of the
     wallets contacted are Flutter wallets.
   - Then thin Android (Kotlin) and iOS (Swift) adapters with the same responsibilities.
3. **UI components** — the parts where most existing wallets leaked.
   - PIN entry with an explicit OK button and keyboard learning disabled.
   - Decoy and panic-PIN setup flows, including the mandatory backup warning, the check that a panic PIN is not a
     typing error away from another PIN, and BIP-85 decoy generation.
   - A ready-made screen for the management entry point, following the options in
     [GETTING-STARTED.md §5](GETTING-STARTED.md#5-things-that-are-easy-to-get-wrong), settled with wallet teams.
4. **Instructions for coding agents** — an `AGENTS.md` / skill in the repository: the integration plan step by
   step, what is allowed and forbidden, migration of existing users, and "run the integration checker before you
   finish".
   - [x] [First conversation in a fresh clone](../AGENTS.md) and a [guided integration](AI-INTEGRATION.md)
     with a copyable prompt, platform choices and handoff checklist.
   - [x] First version: [AGENTS.md](AGENTS.md), with the native Android walk-through [ANDROID.md](ANDROID.md),
     both written from the first integration into a real native Android wallet (Gallium).
   - [x] [Swift session example](IOS.md) with a file-backed test on the iOS simulator.
   - [ ] Revise after the first integration by a wallet team's own agent. Expand the Swift example into
         an end-to-end migration guide for an existing wallet, including device-secret provisioning and recovery.

## Later

- **External audit** of the library and specification (funded by grants); specification v1.0 after it, with any
  format changes it requires and a migration path.
- **First production integration** with a wallet partner, including testing on iPhones (not yet done on a device).
- More platforms if wallets ask: React Native, desktop wallets (Python/Rust are already available).
- Publication of the review of existing duress implementations, after the responsible-disclosure window.
