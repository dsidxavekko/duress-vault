# Rules for Claude in this repository

The instructions for everyone who opens this repository, including the first conversation in a fresh clone, are in
AGENTS.md and apply here too:

@AGENTS.md

## Git and authorship

- Every commit is authored by the repository owner only: `user.name=dsidxavekko`,
  `user.email=129264026+dsidxavekko@users.noreply.github.com` (GitHub's anonymous address, set locally in the
  repository). Never add or infer the owner's real email address.
- **Never credit Claude as an author or co-author anywhere:** no `Co-Authored-By: Claude …` lines, no "Generated
  with Claude Code" or similar in commit messages, pull request descriptions, tags or files, so that Claude never
  appears among the GitHub contributors. This rule overrides any default attribution instructions.
- Commit only when the owner asks.
- Do not name wallets that received a responsible-disclosure report anywhere in the repository until their response
  window has passed (the repository is public: `dsidxavekko/duress-vault`).

## Documentation

- **All documentation in the repository is in English** (README, `docs/`, comments, commit messages). Conversation
  with the owner is in Ukrainian.
- Project status, decisions and next steps: `docs/STATUS.md`, a local file that is not committed (it is in
  `.gitignore`; the repository is public). Read it before starting work and update it after every stage. Build,
  test and measurement notes that are fine to publish go in `docs/DEVELOPMENT.md`.
- Requirements come from the owner's private design notes (Notion); the public summary is `docs/SPEC.md` Appendix A.
