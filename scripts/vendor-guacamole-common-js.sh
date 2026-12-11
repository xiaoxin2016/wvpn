#!/bin/sh
# Rebuilds internal/rdp/assets/guacamole-common.js from the Apache Guacamole
# source release, the way its own build does: the license header, then every
# module concatenated. The release tarball is checked against the SHA-256
# pinned below, and against its GPG signature when gpg is available.
#
#   scripts/vendor-guacamole-common-js.sh
set -eu

VERSION=1.6.0
SHA256=81f9fd5a7b4377fb0ee295d0d4fec92e9667f2aafaa3d0ed8937f535deabdee4
BASE=https://dlcdn.apache.org/guacamole/$VERSION/source
TARBALL=guacamole-client-$VERSION.tar.gz
OUT=$(cd "$(dirname "$0")/.." && pwd)/internal/rdp/assets

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

curl -fsSLO "$BASE/$TARBALL"
echo "$SHA256  $TARBALL" | sha256sum -c -

if command -v gpg >/dev/null 2>&1; then
	curl -fsSLO "$BASE/$TARBALL.asc"
	curl -fsSL -o KEYS https://downloads.apache.org/guacamole/KEYS
	GNUPGHOME="$work/gnupg"; export GNUPGHOME
	mkdir -m 700 "$GNUPGHOME"
	gpg -q --import KEYS 2>/dev/null
	gpg -q --verify "$TARBALL.asc" "$TARBALL"
fi

tar xzf "$TARBALL"
src=guacamole-client-$VERSION/guacamole-common-js/src/main/webapp
{
	printf '/* guacamole-common-js %s, built from the Apache Guacamole source release\n' "$VERSION"
	printf ' * %s (sha256 %s)\n' "$BASE/$TARBALL" "$SHA256"
	printf ' * by scripts/vendor-guacamole-common-js.sh. Do not edit. */\n'
	cat "$src/common/license.js"
	for f in $(cd "$src/modules" && LC_ALL=C ls *.js); do
		cat "$src/modules/$f"
		echo
	done
} > "$OUT/guacamole-common.js"
cp guacamole-client-$VERSION/LICENSE "$OUT/guacamole-LICENSE"
cp guacamole-client-$VERSION/NOTICE "$OUT/guacamole-NOTICE"
echo "wrote $OUT/guacamole-common.js ($(wc -c < "$OUT/guacamole-common.js") bytes)"
