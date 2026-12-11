package rdp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeBundle packs files (path → content; a "->target" content makes a
// symlink) the way scripts/guacd-bundle does, with a manifest unless told not
// to.
func fakeBundle(t *testing.T, files map[string]string, manifest bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var lines []string
	for _, n := range names {
		c := files[n]
		if target, ok := strings.CutPrefix(c, "->"); ok {
			tw.WriteHeader(&tar.Header{Name: "guacd/" + n, Typeflag: tar.TypeSymlink, Linkname: target})
			continue
		}
		mode := int64(0o644)
		if strings.HasPrefix(n, "sbin/") || strings.HasSuffix(n, ".so") {
			mode = 0o755
		}
		tw.WriteHeader(&tar.Header{Name: "guacd/" + n, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(c))})
		tw.Write([]byte(c))
		sum := sha256.Sum256([]byte(c))
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+n)
	}
	if manifest {
		m := strings.Join(lines, "\n") + "\n"
		tw.WriteHeader(&tar.Header{Name: "guacd/MANIFEST", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(m))})
		tw.Write([]byte(m))
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// withBundle makes b the embedded bundle for the length of the test.
func withBundle(t *testing.T, b []byte) {
	t.Helper()
	old := embeddedBundle
	embeddedBundle = b
	bundleID = sync.OnceValue(func() string {
		sum := sha256.Sum256(embeddedBundle)
		return hex.EncodeToString(sum[:8])
	})
	t.Cleanup(func() {
		embeddedBundle = old
		bundleID = sync.OnceValue(func() string {
			sum := sha256.Sum256(embeddedBundle)
			return hex.EncodeToString(sum[:8])
		})
	})
}

var goodFiles = map[string]string{
	"sbin/guacd":                       "#!guacd",
	"lib/libguac.so.25.0.0":            "libguac",
	"lib/libguac.so.25":                "->libguac.so.25.0.0",
	"lib64/freerdp2/libdisp-client.so": "disp",
	"BUILDINFO":                        "guacamole-server 1.6.0; test\nmore",
}

func TestTheBundleUnpacksAndIsCheckedEveryTime(t *testing.T) {
	withBundle(t, fakeBundle(t, goodFiles, true))
	root := filepath.Join(t.TempDir(), "guacd")
	u, err := unpackBundle(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(u.bin); string(got) != "#!guacd" {
		t.Errorf("guacd: %q", got)
	}
	if u.info != "guacamole-server 1.6.0; test" || !strings.HasSuffix(u.libPath, "/lib64/freerdp2") || u.dir != filepath.Dir(filepath.Dir(u.bin)) {
		t.Errorf("unpacked: %+v", u)
	}
	if st, _ := os.Stat(root); st.Mode().Perm() != 0o700 {
		t.Errorf("root mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(u.bin); st.Mode().Perm() != 0o500 {
		t.Errorf("guacd mode %v", st.Mode().Perm())
	}
	if target, _ := os.Readlink(filepath.Join(u.dir, "lib", "libguac.so.25")); target != "libguac.so.25.0.0" {
		t.Errorf("symlink: %q", target)
	}

	// A changed library, or one slipped in beside the others, is not run:
	// the whole directory is replaced.
	lib := filepath.Join(u.dir, "lib", "libguac.so.25.0.0")
	os.Chmod(lib, 0o600)
	os.WriteFile(lib, []byte("evil"), 0o600)
	if _, err := unpackBundle(root); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(lib); string(got) != "libguac" {
		t.Errorf("a changed library was kept: %q", got)
	}
	os.Chmod(filepath.Join(u.dir, "lib"), 0o700)
	extra := filepath.Join(u.dir, "lib", "libextra.so")
	os.WriteFile(extra, []byte("x"), 0o600)
	if _, err := unpackBundle(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(extra); !os.IsNotExist(err) {
		t.Error("an added library was kept")
	}

	// An earlier version's copy is cleared away.
	old := filepath.Join(root, "guacd-0000000000000000")
	os.MkdirAll(old, 0o700)
	unpackBundle(root)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("an earlier version's copy was left")
	}
}

func TestTheBundleIsNotUnpackedWhereOthersCanWrite(t *testing.T) {
	withBundle(t, fakeBundle(t, goodFiles, true))
	root := filepath.Join(t.TempDir(), "shared")
	os.MkdirAll(root, 0o777)
	os.Chmod(root, 0o777)
	if _, err := unpackBundle(root); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Errorf("unpacked into a world-writable directory: %v", err)
	}
}

func TestAMalformedBundleIsRefused(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"path traversal":   {"sbin/guacd": "x", "../../escape": "x"},
		"absolute symlink": {"sbin/guacd": "x", "lib/evil.so": "->/etc/passwd"},
		"symlink upwards":  {"sbin/guacd": "x", "lib/evil.so": "->../../x"},
	} {
		withBundle(t, fakeBundle(t, files, true))
		if _, err := unpackBundle(filepath.Join(t.TempDir(), "g")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	withBundle(t, fakeBundle(t, goodFiles, false))
	if _, err := unpackBundle(filepath.Join(t.TempDir(), "g")); err == nil {
		t.Error("a bundle without a manifest was accepted")
	}
}

func TestNoBundleMeansTheSystemGuacd(t *testing.T) {
	withBundle(t, nil)
	if EmbeddedGuacd() {
		t.Fatal("an empty bundle counts as embedded")
	}
	if _, err := unpackBundle(t.TempDir()); err == nil {
		t.Error("unpacked a bundle that is not there")
	}
}
