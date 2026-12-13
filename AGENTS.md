# Start here with duress-vault

These instructions apply when the user opens this repository. Reply in the user's language.
Keep repository documentation and code comments in English. Follow the user's specific task
when they already know what they want.

## First conversation in a fresh clone

If the user asks "What do I do here?", "Where do I start?" or anything similar, give a useful
first answer immediately. A newcomer does not need to know Rust, the package name or a prompt
template. Keep the first answer short.

1. Explain in one sentence what they cloned. This is a library with a Flutter demo. A wallet
   can open different profiles from one PIN screen. It is an unaudited prototype. Use only
   synthetic data and a disposable test app.
2. Recommend the smallest first step. From the repository root, run
   `python3 -I tools/duress-check/duress_check.py --strict --summary demo/flutter`
   if local commands are available and the user wants help getting started. This reads the
   demo source with Python 3.10+ and needs no phone, Rust or Flutter. If they only want an
   explanation, show the command instead. Report whether it actually ran and what it checked.
3. Give the next two steps for the most likely goal. If the goal is unknown, recommend trying
   the demo first, then offer integration into their app or work on the library. End with one
   concrete choice. If the user already gave the goal or platform, use it and move forward.

Example first reply when the check has not run, translated into the user's language as needed:

> You cloned a library that lets one PIN screen open different wallet profiles. Use disposable
> test data only. It has not been independently audited.
>
> 1. Check the demo source with `python3 -I tools/duress-check/duress_check.py --strict --summary demo/flutter`.
> 2. Choose Android or iOS. I'll check the tools for that platform and show you what's missing.
> 3. We'll build the demo and open it on a test device. A source scan alone doesn't run the app.
>
> Would you like to try the demo, integrate your own app, or work on the Rust library?

If the user picks a path, continue from the last successful step. Do not repeat the menu.
For example, after "Android demo", check the Android and Dart prerequisites, then list
Flutter devices. If a device is missing, explain how to pick one before offering the build.
After "my existing app", switch to the app survey. Do not start a demo build by default.

## Follow the chosen path

- **Demo.** Follow [Run the demo](docs/AI-INTEGRATION.md#run-the-demo). Check the current
  host and available tools before suggesting installation. Use one target. iOS builds need
  macOS and Xcode. On a host without a mobile SDK, the source check still works.
- **Existing app.** Follow [Integrate an existing app](docs/AI-INTEGRATION.md#integrate-an-existing-app)
  and [the integration rules](docs/AGENTS.md). Locate the actual app checkout and read its
  instructions. If only this clone is open, ask for the app folder and target platform.
  Never substitute a change to `demo/flutter` for work in the user's app.
- **Library development.** Run `tools/duress doctor`, then `cargo test --locked -p duress-core`
  if the prerequisites are present. Start with [development](docs/DEVELOPMENT.md) and
  [contributing](CONTRIBUTING.md). Use [the specification](docs/SPEC.md) for format questions.

## Work in small, verifiable steps

For onboarding, inspect before editing. A question about the project does not authorize SDK
installation, modifying another checkout, publishing anything or changing user data. Keep
existing edits. Never ask for a real PIN, recovery phrase, signing key or wallet file. Use
fixtures for tests. Keep panic, automatic deletion and migration of existing data out of the
initial experiment. Respect the product decisions in the integration rules.

For an error, name the failed step, give the smallest applicable fix and the command to retry.
Distinguish a missing prerequisite from a failed test. Report what passed, what was skipped
and the next action. Never claim the app passed device checks based on a demo or host run.
