# Documentation

New here? The [project README](../README.md) explains what duress-vault does and what it does not protect against.
The library is **not audited yet**: use it for prototypes, reviews and test builds, not for real funds.

## Integrate it into a wallet

Read the first two in order. The rest depends on your platform.

| Guide | What you get |
| --- | --- |
| [Getting started](GETTING-STARTED.md) | A working integration in Kotlin, Swift or Dart, from install to the checks before you ship |
| [Integration checklist](INTEGRATION.md) | Everything outside the library that the app must get right: device secret, storage, UI, backups |
| [Existing Android wallet](ANDROID.md) | The order of work for a native Kotlin wallet that already has a PIN and a seed store |
| [Swift example](IOS.md) | Runnable tests that follow one session on iOS and move an existing wallet into a vault |
| [Flutter demo](../demo/flutter/README.md) | A small app with one lock screen and three PINs |
| [API reference](API.md) | Every type, method and error, in all languages |

## Check the result

| Guide | What you get |
| --- | --- |
| [Integration checker](../tools/duress-check/README.md) | A scan of your source tree, and one verdict together with the device checks |
| [Validation](VALIDATION.md) | How to collect evidence, compare versions, rehearse a release and diagnose a failure |

## Work with a coding agent

| Guide | What you get |
| --- | --- |
| [Start with an AI assistant](AI-INTEGRATION.md) | A first conversation, a demo run and a prompt to copy |
| [Instructions for agents](AGENTS.md) | Rules, decisions to leave to people, a plan and a definition of done |

## Review the design

| Document | What you get |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | The parts, an unlock step by step, and the trust boundaries |
| [Specification](SPEC.md) | The file format, the unlock algorithm, the limitations and the threat model |
| [Assurance case](ASSURANCE.md) | Why the design should be secure, with the evidence and the residual risks |
| [Test vectors](../test-vectors/v1) | Files for checking another implementation of format v1 |
| [Security policy](../SECURITY.md) | How to report a vulnerability privately |

## Contribute and follow the project

| Document | What you get |
| --- | --- |
| [Contributing](../CONTRIBUTING.md) | How to propose a change |
| [Development](DEVELOPMENT.md) | Repository layout, builds, tests, device measurements and known limitations |
| [Governance](../GOVERNANCE.md) | Who decides what |
| [Roadmap](ROADMAP.md) | What is done, what comes next, and why |
| [Changelog](../CHANGELOG.md) | What changed in each release |
