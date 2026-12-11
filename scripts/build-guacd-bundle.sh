#!/bin/sh
# Builds the guacd bundle embedded in the linux/amd64 release, in an
# AlmaLinux 8 container, into internal/rdp/bundle/guacd-linux-amd64.tar.gz.
# Needs Docker on the build machine only; the gateway's servers need nothing.
#
#   scripts/build-guacd-bundle.sh
#
# Extra docker run options (a proxy, its CA) may be passed in DOCKER_RUN_OPTS.
set -eu
IMAGE=almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/internal/rdp/bundle
mkdir -p "$OUT"
# shellcheck disable=SC2086
docker run --rm --platform linux/amd64 ${DOCKER_RUN_OPTS:-} \
	-v "$ROOT/scripts/guacd-bundle:/scripts:ro" -v "$OUT:/out" \
	--tmpfs /build:exec --tmpfs /stage:exec \
	"$IMAGE" bash /scripts/build-in-container.sh
