# Repository rules

## Branches

This repository has exactly two branches, locally and on GitHub: `main` and `dev`.

- Do all development, fixes and improvements on `dev`.
- `main` holds stable code only.
- Merge `dev` into `main` only after the tests pass and every CI check has passed on the `dev` commit being merged. Merge by fast-forward, so `main` receives exactly the tested commit.
- Never create another branch, including feature, release or hotfix branches and branches made by tools (for example agent worktrees or dependency bots).
- Never force-push, rewrite published history, move or delete tags, or bypass hooks, branch protection or other security checks.
- Releases are published from tags on `main`; the publish workflow rejects anything else. Publishing needs the maintainer's explicit approval.
