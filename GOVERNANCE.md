# Governance

> **For:** contributors, wallet teams and funders. **You get:** who decides what, the roles in the project, and
> what happens if the maintainer is gone.

## Model

duress-vault has a single maintainer ([@dsidxavekko](https://github.com/dsidxavekko)), who makes the final
decision on every change, release and security response. Decisions are made in the open where the topic allows:
design questions in issues and pull requests, format decisions recorded in [docs/SPEC.md](docs/SPEC.md) §10, and
direction in [docs/ROADMAP.md](docs/ROADMAP.md). Vulnerabilities are handled privately until they are fixed
([SECURITY.md](SECURITY.md)).

How a decision is made:

1. Anyone can propose a change in an issue or a pull request, with the reasoning and, for code, tests.
2. The maintainer reviews it against the specification, the threat model (SPEC Appendix A) and the rules in
   [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md), and accepts, asks for changes, or declines with a reason.
3. Changes to the vault format or to what the library promises (the threat model, the security
   guarantees in SECURITY.md, the integration guidance) are recorded in SPEC.md or the guides in the same pull request.

Every change reaches `main` through a pull request: a repository ruleset rejects direct pushes, force-pushes and
deletion of the branch, with no bypass for anyone, the maintainer included. While there is one maintainer, the
maintainer merges their own pull requests once CI has passed. When the project has more than one regular
maintainer, this file will change to a documented consensus process, with required reviews on the main branch.

## Roles

| Role | Who | Responsibilities |
| --- | --- | --- |
| **Maintainer** | [@dsidxavekko](https://github.com/dsidxavekko) | Reviews and merges changes; keeps CI, the release gate and dependencies healthy; signs the release tags and approves the releases; triages issues; responds to vulnerability reports within the times in SECURITY.md and publishes advisories; enforces the [code of conduct](CODE_OF_CONDUCT.md); keeps the documentation current with each change |
| **Contributor** | anyone who opens an issue or a pull request | Follows the coding standards and the test policy in DEVELOPMENT.md; licenses contributions under MIT OR Apache-2.0 (README, "License") |
| **Security reporter** | anyone who finds a vulnerability | Reports it privately (SECURITY.md); is credited in the advisory unless they prefer anonymity |
| **Wallet integrator** | wallet teams using the library | Gives feedback on the API and guides; runs the integration checker; reports problems found in their integration |

### Access to sensitive resources

[@dsidxavekko](https://github.com/dsidxavekko) is the only person with write or admin access to the repository, its
settings and secrets, the approval of the `release` environment, the release tags and private vulnerability reports.
The account successor (below) has no access while the maintainer is active.

## Continuity

The project has one maintainer today (bus factor 1); finding a second maintainer is a goal of the roadmap, through
wallet partners and the funded audit. Until then, the project can continue without its maintainer as follows:

- **Account successor.** A trusted person is designated as the successor of the maintainer's GitHub account
  (GitHub's [account successor](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-access-to-your-personal-repositories/maintaining-ownership-continuity-of-your-personal-accounts-repositories)
  setting). If the maintainer dies or can no longer act, GitHub transfers the public repositories to the successor,
  who can then manage issues, accept changes and publish releases, or hand the project to new maintainers.
- **Everything needed to continue is public.** The code, specification, test vectors, CI and release workflows are
  all in this repository, and no other service holds project state. The packages are built and attested by GitHub Actions
  (keyless Sigstore attestations), but the release workflow accepts only a tag signed with an SSH key that `main` lists in
  [.github/allowed_signers](.github/allowed_signers). The maintainer's private key is not needed: a successor adds their
  own public key to that file through a pull request, signs the tag with it and approves the `release` environment.
- **Forks are welcome.** The licence (MIT OR Apache-2.0) lets anyone continue the project under another name.
