# es-capgate

A reverse proxy that lets the tailnet policy decide who a caller is in
Elasticsearch. It sits between `tailscale serve` and Elasticsearch, reads the
caller's [app capability](https://tailscale.com/kb/1537/grants-app-capabilities),
authenticates to Elasticsearch as itself and asks to act as the user the
grant names (`run_as`). Elasticsearch then applies that user's role.

It works on the free Basic license, which has no PKI, OIDC, SAML or JWT
realm: `run_as` works with the file realm.

```
client (person or tagged node, no Elasticsearch credential)
  └─ tailscale serve --accept-app-caps=example.com/cap/es  (terminates TLS)
  └─ unix:/run/es-capgate/http.sock   es-capgate
       Authorization: <its own user>; es-security-runas-user: <granted user>
  └─ https://node:9200                Elasticsearch
```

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

```
es-capgate \
  -socket /run/es-capgate/http.sock \
  -upstream https://node.example.ts.net:9200 \
  -ca-file "$CREDENTIALS_DIRECTORY/ca.crt" \
  -username capgate -password-file "$CREDENTIALS_DIRECTORY/password" \
  -capability example.com/cap/es \
  -users admin,reader,indexer
```

| Flag | |
|---|---|
| `-socket` | Unix socket to listen on. |
| `-upstream` | Elasticsearch, `https://host:port`. TLS 1.3 with `X25519MLKEM768` only. |
| `-ca-file` | PEM bundle that verifies the upstream. |
| `-username`, `-password-file` | The gate's own Elasticsearch user. Read once at start. |
| `-capability` | The capability to read. |
| `-users` | Allowlist and precedence, highest first. |
| `-pass-through` | Forward a request that has no grant but carries its own `Authorization`, unchanged. For migrating clients off passwords; turn it off afterwards. |

The gate's user needs `run_as` for the users in `-users`, and nothing else:

```yaml
capgate:
  run_as: [admin, reader, indexer]
```

`tailscale serve --service=svc:search --https=9200 --accept-app-caps=example.com/cap/es unix:/run/es-capgate/http.sock`

## Trust

The gate believes `Tailscale-App-Capabilities` because only serve can
connect: it listens on a Unix socket, and the systemd unit puts it in a
`0700` runtime directory of its own user, so root (tailscaled) and the gate
reach it and nothing else does. Never put it on a TCP port another local
user can reach.

It refuses a request with two capability headers, drops every `Tailscale-*`
header and any client `Authorization` and `es-security-runas-user` before
forwarding, and answers refusals with an Elasticsearch-shaped
`security_exception` (403).

## Log

One JSON line per request on stdout:

```json
{"time":"…","level":"INFO","msg":"request","login":"ada@example.com","client":"100.64.0.7","mode":"run_as","user":"reader","method":"GET","path":"/idx/_search","status":200,"bytes":512,"duration_ms":4}
```

`login` is set for people only; serve sends no identity for tagged nodes, so
`client` (the last `X-Forwarded-For` entry, serve's) identifies those. The
query string and request body are never logged. Elasticsearch Basic has no
audit log, so this line is the only record of who acted as whom.

## Releasing

Tag `vX.Y.Z` on `main`. The release workflow builds static amd64 and arm64
binaries and `.deb` packages, attests them and publishes the packages to
deb.matchory.net. Add the version's section to `CHANGELOG.md` first.
