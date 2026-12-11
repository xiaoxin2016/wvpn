package rdp

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// The linux/amd64 release carries guacd inside the gateway: guacd built from
// the Apache Guacamole source release with every shared library it needs
// beyond glibc (scripts/build-guacd-bundle.sh). It is unpacked into a private
// directory and checked file by file against its manifest before each start,
// so nothing has to be installed on the server and nothing on disk is trusted
// just for being there.

// embeddedBundle is the packed guacd, set by bundle_embed.go in builds tagged
// guacd_bundle; empty otherwise.
var embeddedBundle []byte

// EmbeddedGuacd reports whether this build carries guacd.
func EmbeddedGuacd() bool { return len(embeddedBundle) > 0 }

var bundleID = sync.OnceValue(func() string {
	sum := sha256.Sum256(embeddedBundle)
	return hex.EncodeToString(sum[:8])
})

// unpacked is guacd as unpacked from the bundle.
type unpacked struct {
	// dir is the unpacked bundle, and the directory guacd runs in: FreeRDP
	// looks for its channel plugins under /proc/self/cwd/lib64/freerdp2.
	dir     string
	bin     string
	libPath string
	info    string // BUILDINFO's first line
}

// unpackBundle makes sure the embedded guacd sits intact under root and says
// where. A directory that does not match the manifest — a file changed,
// missing or added — is replaced as a whole.
func unpackBundle(root string) (*unpacked, error) {
	if !EmbeddedGuacd() {
		return nil, errors.New("this build carries no guacd")
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := privateDir(root); err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "guacd-"+bundleID())
	if err := verifyBundle(dir); err != nil {
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		tmp, err := os.MkdirTemp(root, ".unpack-")
		if err != nil {
			return nil, err
		}
		if err := extractBundle(tmp); err != nil {
			os.RemoveAll(tmp)
			return nil, err
		}
		if err := os.Rename(filepath.Join(tmp, "guacd"), dir); err != nil {
			os.RemoveAll(tmp)
			return nil, err
		}
		os.RemoveAll(tmp)
		if err := verifyBundle(dir); err != nil {
			return nil, fmt.Errorf("the unpacked guacd does not match its manifest: %w", err)
		}
	}
	// Earlier versions' copies are of no further use.
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if n := e.Name(); (strings.HasPrefix(n, "guacd-") && n != filepath.Base(dir)) || strings.HasPrefix(n, ".unpack-") {
				os.RemoveAll(filepath.Join(root, n))
			}
		}
	}
	u := &unpacked{
		bin:     filepath.Join(dir, "sbin", "guacd"),
		dir:     dir,
		libPath: filepath.Join(dir, "lib") + ":" + filepath.Join(dir, "lib64", "freerdp2"),
	}
	if b, err := os.ReadFile(filepath.Join(dir, "BUILDINFO")); err == nil {
		u.info, _, _ = strings.Cut(string(b), "\n")
	}
	return u, nil
}

// privateDir refuses a directory others could write to: whoever can replace
// a library in it runs code as the gateway.
func privateDir(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by other users (mode %v); guacd is not unpacked there", dir, st.Mode().Perm())
	}
	return nil
}

// verifyBundle checks an unpacked directory against its manifest: the same
// files, nothing more, with the same contents.
func verifyBundle(dir string) error {
	f, err := os.Open(filepath.Join(dir, "MANIFEST"))
	if err != nil {
		return err
	}
	defer f.Close()
	want := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		sum, name, ok := strings.Cut(s.Text(), "  ")
		if !ok {
			return errors.New("malformed manifest")
		}
		want[name] = sum
	}
	// The manifest itself must be the one in this build.
	if got, err := manifestOf(embeddedBundle); err != nil || !sameManifest(got, want) {
		return errors.New("manifest differs from this build's")
	}
	seen := 0
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "MANIFEST" {
			return nil
		}
		sum, ok := want[filepath.ToSlash(rel)]
		if !ok {
			return fmt.Errorf("unexpected file %s", rel)
		}
		got, err := fileSum(p)
		if err != nil {
			return err
		}
		if got != sum {
			return fmt.Errorf("%s has been changed", rel)
		}
		seen++
		return nil
	})
	if err != nil {
		return err
	}
	if seen != len(want) {
		return errors.New("files are missing")
	}
	return nil
}

func sameManifest(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// manifestOf reads the manifest out of the packed bundle.
func manifestOf(bundle []byte) (map[string]string, error) {
	out := map[string]string{}
	err := walkBundle(bundle, func(h *tar.Header, r io.Reader) error {
		if h.Name != "guacd/MANIFEST" {
			return nil
		}
		s := bufio.NewScanner(r)
		for s.Scan() {
			sum, name, ok := strings.Cut(s.Text(), "  ")
			if !ok {
				return errors.New("malformed manifest")
			}
			out[name] = sum
		}
		return s.Err()
	})
	if len(out) == 0 && err == nil {
		err = errors.New("the bundle has no manifest")
	}
	return out, err
}

func walkBundle(bundle []byte, fn func(*tar.Header, io.Reader) error) error {
	zr, err := gzip.NewReader(bytes.NewReader(bundle))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(h, tr); err != nil {
			return err
		}
	}
}

// extractBundle unpacks the bundle under dir. Only regular files, directories
// and relative symlinks that stay inside the bundle are accepted.
func extractBundle(dir string) error {
	return walkBundle(embeddedBundle, func(h *tar.Header, r io.Reader) error {
		name := path.Clean(h.Name)
		if name != "guacd" && !strings.HasPrefix(name, "guacd/") || strings.Contains(name, "..") {
			return fmt.Errorf("bundle entry %q is outside the bundle", h.Name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			return os.MkdirAll(dst, 0o700)
		case tar.TypeSymlink:
			if path.IsAbs(h.Linkname) || strings.Contains(h.Linkname, "..") || strings.Contains(h.Linkname, "/") {
				return fmt.Errorf("bundle link %q → %q leaves its directory", h.Name, h.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			return os.Symlink(h.Linkname, dst)
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return err
			}
			mode := os.FileMode(0o400)
			if h.FileInfo().Mode()&0o111 != 0 {
				mode = 0o500
			}
			f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, r); err != nil {
				f.Close()
				return err
			}
			return f.Close()
		}
		return fmt.Errorf("bundle entry %q has an unexpected type", h.Name)
	})
}
