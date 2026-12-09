# es-capgate

A reverse proxy on a Unix socket between `tailscale serve` and
Elasticsearch: it reads the caller's Tailscale app capability and forwards
with its own credential plus `es-security-runas-user`. README.md explains
the deployment, SECURITY.md the guarantees.

- `make check` is the gate: golangci-lint (v2.15.0, via `go run`),
  actionlint, zizmor `--pedantic`, `go test -race`, govulncheck. Run it
  before claiming anything works.
- Every decision lives in `internal/capgate`; `cmd/es-capgate` only wires
  flags, TLS and the socket. Keep it that way.
- Any change to what the gate admits, strips, forwards or logs is a change
  to SECURITY.md's guarantees: update them, and tag the guarding tests
  `// Guards: Gn` (`TestEveryGuaranteeIsGuarded` enforces this).
- Grants are parsed with `encoding/json/v2` on purpose: it refuses
  duplicate names and case-folded matches that v1 accepts.
- Workflows: actions pinned by full SHA with a version comment,
  `persist-credentials: false`, least privilege per job. Nothing that holds
  `id-token: write` builds code, except the attest workflows, which build
  nothing.
- Prose style: short declarative sentences, no marketing. Match the
  existing README.
