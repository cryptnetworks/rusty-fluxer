# Rusty Fluxer security

Treat the preview and review branches as experimental. No branch is qualified for production.
For a suspected issue in this fork use **Security → Report a vulnerability** on this
repository if available. If private reporting is unavailable, ask the maintainers for
a private contact channel without disclosing the issue. Never post credentials, personal
data, database records, private logs or reproduction material in a public issue or PR.
Include the affected revision, platform, feature and expected authorization boundary
in your private report. Upstream Fluxer has a [separate policy](docs/upstream/github/SECURITY.md).

## Before requesting review

In a trusted clean checkout on Linux AMD64, follow the [local preflight guide](rust-port/SECURITY.md)
to provision pinned tools. Use the reviewed base of the change, including for stacked branches.

```sh
set -eu
base=$(git rev-parse --verify 'origin/dev/devops^{commit}')
git merge-base --is-ancestor "$base" HEAD
python3 -B rust-port/security/preflight.py --base "$base"
```

For a stacked review replace the ref with its actual parent branch. Confirm both source
and change-range secret scans passed. Keep reports private. Resolve missing tools, stale
advisories and any unscanned range before promotion. Run relevant locked tests, lint
and the unmodified client journey on disposable data. A source pass alone leaves
native image scans, SBOMs, Helm lifecycle and the strict parity gate outstanding.

The [update configuration](.github/dependabot.yml) proposes at most one open version
update per listed ecosystem against development. Review the complete lockfile delta,
toolchain compatibility and affected consumers. It does not enable security alerts,
change the default branch, authorize automatic merging or cover inherited client packages.
