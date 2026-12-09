# es-capgate

[![CI](https://github.com/matchory/es-capgate/actions/workflows/ci.yml/badge.svg)](https://github.com/matchory/es-capgate/actions/workflows/ci.yml)
[![CodeQL](https://github.com/matchory/es-capgate/actions/workflows/codeql.yml/badge.svg)](https://github.com/matchory/es-capgate/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/matchory/es-capgate/badge)](https://scorecard.dev/viewer/?uri=github.com/matchory/es-capgate)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](#verifying-a-release)
[![Go Reference](https://pkg.go.dev/badge/github.com/matchory/es-capgate.svg)](https://pkg.go.dev/github.com/matchory/es-capgate)

A reverse proxy that lets the tailnet policy decide who a caller is in
Elasticsearch. It sits between `tailscale serve` and Elasticsearch, reads the
caller's [app capability](https://tailscale.com/kb/1537/grants-app-capabilities),
authenticates to Elasticsearch as itself and asks to act as the user the
grant names (`run_as`). Elasticsearch then applies that user's role.

It works on the free Basic license, which has no PKI, OIDC, SAML or JWT
realm: `run_as` works with the file realm.

```text
client (person or tagged node, no Elasticsearch credential)
  └─ tailscale serve --accept-app-caps=example.com/cap/es  (terminates TLS)
  └─ unix:/run/es-capgate/http.sock   es-capgate
       Authorization: <its own user>; es-security-runas-user: <granted user>
  └─ https://node:9200                Elasticsearch
```

## Installing

From the apt repository at deb.matchory.net (Ubuntu `noble` and `resolute`,
`amd64` and `arm64`):

```sh
sudo curl -fsSLo /etc/apt/keyrings/matchory.asc https://deb.matchory.net/matchory.asc
echo "deb [signed-by=/etc/apt/keyrings/matchory.asc] https://deb.matchory.net $(. /etc/os-release && echo "$VERSION_CODENAME") main" |
  sudo tee /etc/apt/sources.list.d/matchory.list
sudo apt-get update && sudo apt-get install es-capgate
```

The package holds the binary only. Start from the
[example systemd unit](examples/systemd/es-capgate.service): it sets up the
socket directory the [trust model](#trust) relies on.

Static binaries for Linux are on the
[releases page](https://github.com/matchory/es-capgate/releases), and
`go install github.com/matchory/es-capgate/cmd/es-capgate@latest` builds
from source with Go 1.27 or later.

## Verifying a release

Every binary and package carries [SLSA Build L3](https://slsa.dev/spec/v1.0/levels#build-l3)
provenance, signed by a reusable workflow that the build steps cannot
reach. Check that a file was built by this repository's release workflow
from a tag, with the [GitHub CLI](https://cli.github.com/):

```sh
# A binary from the releases page.
gh attestation verify es-capgate-linux-amd64 --repo matchory/es-capgate \
  --signer-workflow matchory/es-capgate/.github/workflows/attest.yml \
  --source-ref "refs/tags/v0.1.0"

# The binary's SBOM, attested about the binary.
gh attestation verify es-capgate-linux-amd64 --repo matchory/es-capgate \
  --signer-workflow matchory/es-capgate/.github/workflows/attest.yml \
  --source-ref "refs/tags/v0.1.0" --predicate-type https://spdx.dev/Document/v2.3

# A package; apt-get download es-capgate fetches the one apt would install.
gh attestation verify es-capgate_0.1.0_amd64.deb --repo matchory/es-capgate \
  --signer-workflow matchory/deb-repository/.github/workflows/attest.yml \
  --source-ref "refs/tags/v0.1.0"
```

`SHA256SUMS` on each release lists every asset.

## The grant

One capability, one field. Each grant names one Elasticsearch user:

```jsonc
{
  "src": ["tag:indexer"],
  "dst": ["svc:search", "tag:search"],
  "app": { "example.com/cap/es": [ { "user": "indexer" } ] },
}
```

A caller whose grants name several users (a person in two groups) acts as
the one listed first in `-users`. A grant naming a user not in `-users`
refuses the request, whatever else the caller holds: that is a policy
mistake to fix, not something to work around.

## Running it

```sh
es-capgate \
  -socket /run/es-capgate/http.sock \
  -upstream https://node.example.ts.net:9200 \
  -ca-file "$CREDENTIALS_DIRECTORY/ca.crt" \
  -username capgate -password-file "$CREDENTIALS_DIRECTORY/password" \
  -capability example.com/cap/es \
  -users admin,reader,indexer
```

| Flag | Default | |
|---|---|---|
| `-socket` | `/run/es-capgate/http.sock` | Unix socket to listen on. |
| `-upstream` | | Elasticsearch, `https://host:port`. TLS 1.3 with `X25519MLKEM768` only. |
| `-ca-file` | | PEM bundle that verifies the upstream. |
| `-username`, `-password-file` | `capgate`, none | The gate's own Elasticsearch user. Read once at start. |
| `-capability` | | The capability to read. |
| `-users` | | Allowlist and precedence, highest first. |
| `-pass-through` | off | Forward a request that has no grant but carries its own `Authorization`, unchanged. For migrating clients off passwords; turn it off afterwards. |
| `-version` | | Print the version and exit. |

The gate's user needs `run_as` for the users in `-users`, and nothing else:

```yaml
capgate:
  run_as: [admin, reader, indexer]
```

Then point serve at the socket:

```sh
tailscale serve --service=svc:search --https=9200 \
  --accept-app-caps=example.com/cap/es unix:/run/es-capgate/http.sock
```

## Trust

The gate believes `Tailscale-App-Capabilities` because only serve can
connect: it listens on a Unix socket, and the systemd unit puts it in a
`0700` runtime directory of its own user, so root (tailscaled) and the gate
reach it and nothing else does. Never put it on a TCP port another local
user can reach.

It refuses a request with two capability headers or a capability document
that is not plain (malformed, or holding a name twice), drops every
`Tailscale-*` header, any client `Authorization` and every header
Elasticsearch reads an identity from (`es-security-runas-user`,
`es-secondary-authorization`, `es-client-authentication`) before forwarding, and answers refusals with an
Elasticsearch-shaped `security_exception` (403). [SECURITY.md](SECURITY.md)
lists each guarantee with the test that checks it.

## Log

One JSON line per request on stdout:

```json
{"time":"…","level":"INFO","msg":"request","login":"ada@example.com","client":"100.64.0.7","mode":"run_as","user":"reader","method":"GET","path":"/idx/_search","status":200,"bytes":512,"duration_ms":4}
```

`login` is set for people only; serve sends no identity for tagged nodes, so
`client` (the last `X-Forwarded-For` entry, serve's) identifies those. The
query string and request body are never logged. Elasticsearch Basic has no
audit log, so this line is the only record of who acted as whom.

## Security

[SECURITY.md](SECURITY.md) states what the gate guarantees, against whom and
under which assumptions, and how to report a vulnerability.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). `make check` runs what CI gates on.

## License

[MIT](LICENSE)
