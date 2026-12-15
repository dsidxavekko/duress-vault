# Contributing

Thank you for helping. duress-vault protects people under coercion, so changes are held to a high bar: every change
comes with tests, and the specification and guides change together with the code.

## Before you start

- **Vulnerabilities:** report them privately, never in an issue or pull request. See [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the bug report form. Never attach a real vault file, PIN or seed.
- **Questions, wallet integration and design ideas:** use
  [Discussions](https://github.com/dsidxavekko/duress-vault/discussions) or an issue.
- **Larger changes** (the vault format, the API, the threat model): open an issue first, so the approach can be
  agreed before you write code. Format decisions are recorded in [docs/SPEC.md](docs/SPEC.md) §10.

## Making a change

1. Fork the repository and work on a branch.
2. Build and test as described in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) ("How to run everything"), and follow
   its coding standards: no warnings, formatted code, tests with every change. Generated bindings are not edited by
   hand.
3. Update the documentation the change affects: `docs/SPEC.md` for the format or the threat model, the guides for
   integration advice, `CHANGELOG.md` for anything users notice.
4. Open a pull request and fill in the template. The required checks must pass.
   When a documentation-only PR touches `README.md` or `docs/GETTING-STARTED.md`, CI compiles
   the [guide examples](docs/DEVELOPMENT.md#check-the-guide-examples). Keep code fences and
   language labels intact. If you add or split an example, update its test inputs too.

The maintainer reviews every pull request against the specification and the threat model, and merges with squash.
Who decides what: [GOVERNANCE.md](GOVERNANCE.md).

## License

Unless you state otherwise, any contribution you submit for inclusion is dual licensed under
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE), at the user's option, without additional terms.

## Conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
