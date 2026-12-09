# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1]

No change to the gate. The release tag is signed from this version on, so
`git tag -v v0.1.1` verifies who cut it.

## [0.1.0]

First release: maps a Tailscale app capability grant to an Elasticsearch
user through `run_as`, on a Unix socket for `tailscale serve`, with one JSON
log line per request and an optional pass-through for clients still
migrating off passwords. Binaries and packages carry SLSA Build L3
provenance; the binaries also carry an attested SBOM.

[0.1.1]: https://github.com/matchory/es-capgate/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/matchory/es-capgate/releases/tag/v0.1.0
