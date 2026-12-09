# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/matchory/es-capgate/security/advisories/new).
Do not open a public issue, pull request or discussion for them.

Include what is affected, how to reproduce it, and the impact you expect. We
will confirm receipt, keep you informed while we work on a fix, and credit
you in the advisory unless you prefer otherwise.

Vulnerabilities in Tailscale go to [Tailscale](https://tailscale.com/security),
and those in Elasticsearch to [Elastic](https://www.elastic.co/community/security).

## Supported versions

Fixes go into the latest release. Older releases are not patched.

## Security model

es-capgate decides one thing: which Elasticsearch user a request acts as.
Elasticsearch decides what that user may do. The guarantees below hold
provided the environment properties after them hold. Each test that verifies
a guarantee carries its ID (`// Guards: G1`), and a test fails if a
guarantee listed here has none.

### G1: A request acts only as a user its grants name and `-users` lists

Attackers: any tailnet node or person that can reach the service.
Assumes: E1, E2, E3.

A request that reaches Elasticsearch with the gate's credential carries
exactly one `es-security-runas-user`: the user, among those the caller's
grants for `-capability` name, that comes first in `-users`. A request
whose grants name no user reaches Elasticsearch only under `-pass-through`,
and then with the caller's own `Authorization` and nothing of the gate's.

### G2: An ambiguous or unexpected grant refuses

Attackers: a policy author's mistake; anything that adds a header between
serve and the gate.
Assumes: E1.

The gate answers 403 without contacting Elasticsearch, and does not fall
back to another grant or to pass-through, when the request carries
`Tailscale-App-Capabilities` more than once, when that header is not
well-formed JSON or holds a name twice, or when any grant for `-capability`
names a user `-users` does not list. A header that holds no grant for
`-capability` (absent, empty, `null`, or an empty list) is no grant, not an
ambiguous one: it refuses, or passes through under `-pass-through`.

### G3: The client's own identity headers never reach Elasticsearch

Attackers: any caller, including one holding another Elasticsearch
credential.
Assumes: none.

The gate removes the caller's `Authorization` (except under `-pass-through`
with no grant), every header Elasticsearch reads an identity from
(`es-security-runas-user`, `es-secondary-authorization`,
`es-client-authentication`), and every `Tailscale-*` header before
forwarding, however many times each appears. Go's HTTP server
canonicalizes header names, so their case does not matter.

### G4: The log holds no secrets, and callers cannot forge its lines

Attackers: a reader of the gate's log.
Assumes: none.

The per-request log line holds neither the gate's password nor any
`Authorization` value, nor the query string or body of the request. Each
record is one JSON object on one line: values the caller controls (path,
login, the user a refused grant names) are escaped, so a caller cannot
start a line of their own.

### G5: The gate talks only to the Elasticsearch `-ca-file` vouches for

Attackers: anyone on the network path between the gate and Elasticsearch.
Assumes: E4.

The gate sends its credential only over TLS 1.3 with `X25519MLKEM768`, to a
server whose certificate chains to `-ca-file` (not the system roots) and
names the `-upstream` host. It ignores `HTTPS_PROXY` and similar variables.
A server that cannot meet that gets no request; the caller gets a 502.

### G6: The socket is no wider than its directory

Attackers: another local user on the gate's host.
Assumes: E1.

The gate replaces a stale socket at start and leaves the socket mode
`0600`, owned by its own user.

## Environment

The gate relies on these. They are deployment properties: the example unit
in [`examples/systemd`](examples/systemd/es-capgate.service) sets up E1 and
E4.

- **E1: Only tailscaled and the gate can connect to the socket.** The socket
  lives in a `0700` directory of the gate's user, which root (tailscaled)
  reaches and nobody else does. On a TCP port or in a shared directory, any
  local user could send any capability header.
- **E2: serve sets `Tailscale-App-Capabilities` from the policy.** It
  replaces any value the client sent, with the grants the tailnet policy
  gives the caller for the capabilities named in `--accept-app-caps`.
- **E3: Elasticsearch enforces `run_as`.** The gate's user has `run_as` for
  the users in `-users` and no other privilege, and those users' roles are
  what each should be able to do.
- **E4: The CA and password files are the gate's alone.** Readable by the
  gate's user only, for instance through systemd credentials.

## Out of scope

- What a user may do in Elasticsearch: that is its role.
- Denial of service by a caller the policy admits.
- A compromised tailscaled, Tailscale control plane or host root.
