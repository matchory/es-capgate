# Contributing

Thanks for helping. Bug reports and pull requests are welcome; for anything
that changes what the gate admits or forwards, open an issue first so the
change to the [security model](SECURITY.md#security-model) can be agreed
before the code. Report vulnerabilities privately, as SECURITY.md describes.

## Development

You need Go 1.27 or later and, for the workflow lint,
[zizmor](https://docs.zizmor.sh/installation/) at the version `make
zizmor-version` prints. Every other tool is pinned in `go.mod`'s `tool`
block or in the Makefile, and CI runs the Makefile's targets, so local runs
match CI.

| Command | |
|---|---|
| `make check` | Everything CI gates on: lint, tests, govulncheck. Run it before pushing. |
| `make test` | Tests with the race detector. |
| `make lint` | golangci-lint, actionlint, zizmor; `make lint-go` and `make lint-workflows` run each half. |
| `make fmt` | Format the Go code in place. |
| `make fuzz` | Fuzz the capability parser; `FUZZTIME=10m make fuzz` for longer. |
| `make build`, `make deb` | A static binary, and a `.deb` around it, in `dist/`. |

`cmd/es-capgate` wires flags, TLS and the socket; `internal/capgate` is the
proxy and holds every decision. The end-to-end test in `cmd/es-capgate`
runs the gate on a real socket in front of a TLS 1.3 upstream.

## Changes

- One logical change per pull request, with tests. A change to what the
  gate admits, strips or logs updates SECURITY.md, and the tests that
  verify a guarantee say so with `// Guards: Gn`; a test fails when a
  listed guarantee has none.
- A fuzz failure leaves its input in `testdata/fuzz/`; commit it with the
  fix, as a regression test.
- Add a line under `## [Unreleased]` in CHANGELOG.md, creating the section
  at the top if there is none, for anything a user would notice.
- Commit messages say what changed and why, in the imperative.

## Releasing

Releases are cut from `main` by a maintainer. A tag ruleset lets only
maintainers create `v*` tags and forbids moving or deleting them: the
release workflow and the attest workflow run from the tag's own commit, so
whoever may create a tag decides what gets signed. deb.matchory.net also
refuses packages from an unprotected tag.

1. Rename `## [Unreleased]` in CHANGELOG.md to `## [X.Y.Z]`, add its link
   at the bottom, and merge that.
2. Check that the weekly fuzz run on `main` passed.
3. Tag the merge commit and push the tag: `git tag -s vX.Y.Z && git push origin vX.Y.Z`.

The release workflow refuses a tag that is not on `main` or has no
CHANGELOG section. It builds static `amd64` and `arm64` binaries and `.deb`
packages without caches, has them attested by reusable workflows the build
cannot reach, creates the GitHub release with `SHA256SUMS`, and publishes
the packages to deb.matchory.net.
