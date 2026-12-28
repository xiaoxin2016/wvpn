package webvpn

import (
	"bytes"
	"embed"
	"net/http"
	"net/url"
	"time"

	"github.com/xiaoxin2016/wvpn/internal/webasset"
)

//go:embed assets/portal.html assets/untrusted.html assets/shim.js
var assetsFS embed.FS

var portalTmpl = webasset.MustTemplate(assetsFS, "assets/portal.html")

var untrustedTmpl = webasset.MustTemplate(assetsFS, "assets/untrusted.html")

var shimJS = webasset.MustJS(assetsFS, "assets/shim.js")

// Bookmark is one entry on the landing page.
type Bookmark struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Note string `json:"note,omitempty"`
}

// Category groups bookmarks on the landing page.
type Category struct {
	Name  string     `json:"name"`
	Items []Bookmark `json:"items"`
}

// Portal is the configurable content of the landing page.
type Portal struct {
	// Name is shown in the header and the document title.
	Name string
	// Title, when set and non-empty, replaces Name; it is read on every page
	// load, so the site title set in the admin console applies at once.
	Title func() string
	// Version is the build's version, shown at the foot of the page.
	Version string
	// Categories are curated links, used when Bookmarks is nil.
	Categories []Category
	// Bookmarks, when set, is consulted on every page load, so edits made in
	// the admin console show up without a restart.
	Bookmarks func() []Category
}

// categories returns the links to render.
func (p Portal) categories() []Category {
	if p.Bookmarks != nil {
		return p.Bookmarks()
	}
	return p.Categories
}

type portalItem struct {
	Name string
	// URL is the display form (host plus path); Target is the absolute URL kept
	// for the browser-side "recently visited" list.
	URL    string
	Target string
	Href   string
	Note   string
	Icon   string
}

type portalCategory struct {
	Name  string
	Items []portalItem
}

// Desktop is a remote desktop listed on the portal.
type Desktop struct {
	ID   string
	Name string
	Note string
}

type portalDesktop struct {
	ID   string
	Name string
	Note string
	Href string
	Icon string
}

type portalData struct {
	Desktops []portalDesktop
	// RDP is whether the address bar may open a remote desktop by host, and
	// RDPScript whether the connect card is loaded at all.
	RDP        bool
	RDPScript  bool
	Name       string
	Email      string
	Admin      bool
	SignedIn   bool
	URLMode    string
	Version    string
	Categories []portalCategory
}

func (h *Handler) servePortal(w http.ResponseWriter, r *http.Request) {
	// Bookmarks are addresses the browser will follow, so they carry the
	// scheme the browser is using.
	codec := h.codecSecure(h.isSecure(r))
	data := portalData{Name: h.opts.Portal.Name, URLMode: codec.Name(), Version: h.opts.Portal.Version}
	if t := h.opts.Portal.Title; t != nil {
		if s := t(); s != "" {
			data.Name = s
		}
	}
	if data.Name == "" {
		data.Name = "WebVPN"
	}
	if h.opts.Identity != nil {
		data.Email, data.Admin, data.SignedIn = h.opts.Identity.User(r)
	}
	if h.desktops != nil && data.SignedIn {
		list, direct := h.desktops(data.Email)
		for _, d := range list {
			data.Desktops = append(data.Desktops, portalDesktop{
				ID: d.ID, Name: d.Name, Note: d.Note, Href: "#rdp=" + url.QueryEscape(d.ID), Icon: firstRune(d.Name),
			})
		}
		data.RDP = direct
		data.RDPScript = direct || len(list) > 0
	}
	for _, c := range h.opts.Portal.categories() {
		pc := portalCategory{Name: c.Name}
		for _, it := range c.Items {
			u, err := ParseUserInput(it.URL)
			if err != nil {
				continue
			}
			pc.Items = append(pc.Items, portalItem{
				Name:   it.Name,
				URL:    u.Host + u.Path,
				Target: u.String(),
				Href:   codec.Encode(u),
				Note:   it.Note,
				Icon:   firstRune(it.Name),
			})
		}
		if len(pc.Items) > 0 {
			data.Categories = append(data.Categories, pc)
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := portalTmpl.Execute(w, data); err != nil {
		h.log.Printf("webvpn: rendering portal: %v", err)
	}
}

func firstRune(s string) string {
	for _, r := range s {
		return string(r)
	}
	return "·"
}

var shimModTime = time.Now()

func serveShim(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	http.ServeContent(w, r, "shim.js", shimModTime, bytes.NewReader(shimJS))
}

// SetIdentity attaches the identity layer. sessionCookie names the gateway's
// own cookie, which is then stripped from every upstream request.
func (h *Handler) SetIdentity(id Identity, sessionCookie string) {
	h.opts.Identity = id
	h.opts.SessionCookie = sessionCookie
}

// SetDesktops supplies the remote desktops an account may open, for the
// portal, and whether it may also open one by typing a host.
func (h *Handler) SetDesktops(fn func(email string) (list []Desktop, direct bool)) { h.desktops = fn }

// SetClientIP names where a request's browser is, for the targets the operator
// chooses to tell.
func (h *Handler) SetClientIP(fn func(*http.Request) string) {
	h.opts.ClientIP = fn
}
