#!/bin/sh
set -eu
cd "$(dirname "$0")"
TAG=xgw-pilot:0.8.1
OUT=xgw-pilot-0.8.1-arm64.tar
# Official Xray is pinned by digest in Dockerfile. The vendor Alpine 3.23
# tag is acceptable for this pilot; pin its manifest digest for release.
docker buildx build --platform linux/arm64 --load -t "$TAG" .
[ "$(docker image inspect "$TAG" --format '{{.Os}}/{{.Architecture}}')" = linux/arm64 ]
docker save "$TAG" -o "$OUT"
sha256sum "$OUT" > "$OUT.sha256"
cat "$OUT.sha256"
