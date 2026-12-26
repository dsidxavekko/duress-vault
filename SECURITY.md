# Security policy

duress-vault protects people under coercion, so a flaw in it can put someone at physical risk, not only their
funds. Please report vulnerabilities privately and give us time to fix them before anything is published.

## Status

> [!WARNING]
> The library and its specification (`docs/SPEC.md`, v0.1 draft) have **not been audited**. No release is
> recommended for protecting real funds yet.

Reports against the current `main` branch and the latest release are welcome.

| Version | Supported |
| --- | --- |
| `main` | Yes |
| The [latest release](https://github.com/dsidxavekko/duress-vault/releases) | Yes. A fix is made on `main` and comes as a new release |
| Earlier releases | No. Upgrade to the latest one |

## How to report

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a
vulnerability**, or go straight to <https://github.com/dsidxavekko/duress-vault/security/advisories/new>. Only the
maintainer sees the report. If you cannot use GitHub, write to **duress-vault@proton.me** (encrypted
end to end with other Proton users).

> [!CAUTION]
> Please do not open a public issue, pull request or discussion for a vulnerability.

A useful report says:

- what is affected (file format, unlock logic, panic, bindings, build hook, demo, documentation);
- which threat it concerns (A1–A5 and G1–G4 in `docs/SPEC.md` Appendix A), and what an attacker gains;
- how to reproduce it: a test, a crafted vault file, a fuzz input or a sequence of calls;
- the commit you tested.

## What to expect

- Acknowledgement within 7 days.
- An assessment, and a plan or a fix, within 30 days.
- Coordinated disclosure: we publish a GitHub security advisory together with the fix, normally within 90 days of
  the report. If a fix needs longer (for example a format change), we agree a date with you.
- Credit in the advisory, under the name you choose, unless you prefer to stay anonymous.

## Published vulnerabilities

Vulnerabilities in a release are published as
[GitHub security advisories](https://github.com/dsidxavekko/duress-vault/security/advisories), with the affected
versions and what to do. Security fixes are also listed under "Security" in [CHANGELOG.md](CHANGELOG.md).

## Scope

In scope:

- anything that lets an attacker tell which profile is open, how many profiles exist, or that a panic PIN was used,
  from the vault file, timing, file sizes or write patterns (G2);
- recovering a profile's secret without its PIN, or opening one profile with another profile's PIN;
- a panic PIN that leaves the real profile recoverable, or a panic or auto-wipe that destroys data it should not
  (G4);
- crashes, hangs or excessive memory use caused by a crafted vault file;
- bindings (Kotlin, Swift, Python, Dart) or the Dart build hook undoing these properties;
- mistakes in `docs/SPEC.md` or `docs/INTEGRATION.md` that would lead a wallet to build something insecure.

Out of scope, as stated in the threat model: forensic extraction of a seized device (A4), malware running on the
device (A5), and an attacker who already knows the real wallet's xpub or balance (A3). Byte arrays the bindings hand to the
app are the app's own copies and are not zeroised by the library (the Rust side zeroes its copies; see
`docs/INTEGRATION.md` §2); a concrete way to exploit this is still welcome. Without a device secret, someone who
can replace the vault file and knows one PIN can re-seal that PIN's slot as another kind, as described in
`docs/SPEC.md` §9; this is a documented limit of that mode, not a vulnerability, unless it lets them read a profile
or reaches further than §9 says. The library cannot detect that the vault file was replaced by an older copy of itself:
on the same phone such a copy brings back the profiles, PINs and failed-attempt count it was saved with, also after a
panic or an auto-wipe. Its slots still open only with their PINs.

## Testing

Test against your own builds, local vault files and test devices only. Do not test against other people's wallets
or devices.
