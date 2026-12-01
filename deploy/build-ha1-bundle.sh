#!/bin/sh
# Build a reviewable deployment bundle without publishing or connecting to HA1.
set -eu
cd "$(git rev-parse --show-toplevel)"
export GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=
[ "$(go env GOVERSION)" = go1.27.3 ] || { echo 'need go1.27.3' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for arch in amd64 arm64; do
  GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=true -o "$work/auditsh-linux-$arch" .
done
cp allowlist.yaml "$work/allowlist.yaml"
cp deploy/auditsh-tcpdump "$work/auditsh-tcpdump"
cp deploy/sudoers.botaudit "$work/sudoers.botaudit"
cp deploy/ha1-deploy.md "$work/DEPLOY.md"
# Three-way merge bases preserve any host-local policy additions.
git show v0.2.6:allowlist.yaml > "$work/allowlist.base.yaml"
git show v0.2.6:deploy/sudoers.botaudit > "$work/sudoers.base.botaudit"
git rev-parse HEAD > "$work/SOURCE"
if [ -n "$(git status --porcelain)" ]; then echo 'Built from working tree changes on this commit.' >> "$work/SOURCE"; fi
(cd "$work" && sha256sum ./* > SHA256SUMS)
mkdir -p dist
tar -C "$work" -czf dist/auditsh-ha1-diagnostics.tar.gz .
sha256sum dist/auditsh-ha1-diagnostics.tar.gz
