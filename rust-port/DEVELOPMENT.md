# Rusty Fluxer development and review

Use `dev/devops` as the integration branch. Start `fix/<issue>-<summary>` from its
latest commit. Keep one focused behavior change and its tests together. Never
push a fix directly to `main` or rewrite shared history.

## Before opening a pull request

1. Use the issue's acceptance cases to define the change. Check for an
   existing branch or pull request before starting.
2. Run the relevant regression tests on the exact candidate, and record the
   commit, test command, platform, and result. For a stock-client change,
   separate paired stock-client observations from API or fixture-only tests.
3. Run the applicable checks in [the security guide](SECURITY.md). Keep
   build credentials, private settings, and test data out of the diff and
   public reports. Use a disposable environment for integration tests.
4. For a user-facing behavior or operating change, update the relevant
   [operator or client guide](../docs/operator/README.md) in the same PR.
   Document the exact profile, observed outcome, prerequisites, limitations
   and rollback as applicable. If no guide changes, say why in the PR.
5. Review the staged diff, check its whitespace, and verify the GitHub
   author identity before pushing. State what was not tested.

## Pull request record

Target `dev/devops`. Put `Refs #<issue>` in the description so the issue shows
the link. Include the behavior change, exact validation, remaining gaps,
and how to revert. Mark unfinished work as draft. Do not close an issue
merely because a partial fix is open or a development snapshot exists.

Development pull requests use the local verification results above. The
hosted preview workflow remains for pull requests to `main` and for its
existing release and scheduled triggers. This keeps routine development
changes from building and uploading both architectures. Release gates
still apply: no production publication based on a development test or an
unreviewed result.
