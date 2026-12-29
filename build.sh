#!/bin/sh
set -eu
cd "$(dirname "$0")"
TAG=xgw:0.9.4
OUT=xgw-0.9.4-arm64.tar
# All base images are pinned by digest in Dockerfile.
docker buildx build --platform linux/arm64 --load -t "$TAG" .
[ "$(docker image inspect "$TAG" --format '{{.Os}}/{{.Architecture}}')" = linux/arm64 ]
docker save "$TAG" -o "$OUT"
sha256sum "$OUT" > "$OUT.sha256"
cat "$OUT.sha256"
