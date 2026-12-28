// Package webasset prepares the gateway's own pages and scripts for the
// browser. The sources carry comments for whoever maintains them; what is
// served carries none, since anything a browser receives can be read by
// anyone who opens the page, signed in or not.
package webasset

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/html"
	"github.com/tdewolff/minify/v2/js"
)

var m = func() *minify.M {
	m := minify.New()
	m.Add("text/html", &html.Minifier{
		// Only comments and spare whitespace go: the markup otherwise stays
		// as written, and Go template actions are left for html/template.
		KeepDocumentTags:    true,
		KeepEndTags:         true,
		KeepQuotes:          true,
		KeepDefaultAttrVals: true,
		TemplateDelims:      [2]string{"{{", "}}"},
	})
	scripts := &js.Minifier{KeepVarNames: true}
	m.Add("application/javascript", scripts)
	m.Add("text/javascript", scripts)
	m.AddFunc("text/css", css.Minify)
	return m
}()

// HTML returns a page without its comments, inline scripts and styles
// included.
func HTML(src []byte) ([]byte, error) { return run("text/html", src) }

// JS returns a script without its comments.
func JS(src []byte) ([]byte, error) { return run("application/javascript", src) }

func run(mediatype string, src []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := m.Minify(mediatype, &out, bytes.NewReader(src)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// MustJS is JS for a script embedded in the binary, which is known at build
// time to be well formed.
func MustJS(fsys fs.FS, name string) []byte {
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		panic(err)
	}
	out, err := JS(src)
	if err != nil {
		panic(fmt.Sprintf("webasset: %s: %v", name, err))
	}
	return out
}

// Template parses a page embedded in the binary, its comments removed first.
func Template(fsys fs.FS, name string) (*template.Template, error) {
	src, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	out, err := HTML(src)
	if err != nil {
		return nil, fmt.Errorf("webasset: %s: %w", name, err)
	}
	return template.New(name).Parse(string(out))
}

// MustTemplate is Template for pages known at build time to be well formed.
func MustTemplate(fsys fs.FS, name string) *template.Template {
	t, err := Template(fsys, name)
	if err != nil {
		panic(err)
	}
	return t
}
