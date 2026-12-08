# Changelog

## [0.1.0]

First release: maps a Tailscale app capability grant to an Elasticsearch
user through `run_as`, on a Unix socket for `tailscale serve`, with one JSON
log line per request and an optional pass-through for clients still
migrating off passwords.
