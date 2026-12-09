#!/bin/sh
# version.sh: es-capgate's version, for the build to stamp into the binary:
# the nearest release tag, with the commits since and the commit if not on it
# (v1.2.0-3-gabcdef0), or the commit alone before the first release, marked
# -dirty if the working tree has uncommitted changes.
set -eu
cd "$(dirname "$0")"
exec git describe --tags --always --dirty --match 'v[0-9]*.[0-9]*.[0-9]*'
