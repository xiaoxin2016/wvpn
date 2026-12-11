//go:build guacd_bundle && linux && amd64

package rdp

import _ "embed"

// Built by scripts/build-guacd-bundle.sh; the release workflow builds it before
// compiling linux/amd64 with -tags guacd_bundle.
//
//go:embed bundle/guacd-linux-amd64.tar.gz
var bundleData []byte

func init() { embeddedBundle = bundleData }
