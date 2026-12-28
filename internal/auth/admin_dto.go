package auth

import "github.com/xiaoxin2016/wvpn/internal/store"

// The console's configuration on the wire. Each type names the fields the
// console reads and writes; the stored types are never serialized directly,
// so a field added to the store stays out of the API until it is added here.

type accessView struct {
	Mode  string   `json:"mode"`
	Sites []string `json:"sites"`
}

type gatewayView struct {
	URLMode      string `json:"url_mode"`
	BaseDomain   string `json:"base_domain"`
	Host         string `json:"host"`
	PublicPort   string `json:"public_port"`
	PublicScheme string `json:"public_scheme"`
}

type ssoView struct {
	Mode  string   `json:"mode"`
	Hosts []string `json:"hosts"`
}

type policyView struct {
	SessionMinutes int  `json:"session_minutes"`
	ForwardFor     bool `json:"forward_for"`
}

type bookmarkView struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Note string `json:"note,omitempty"`
}

type groupView struct {
	Name  string         `json:"name"`
	Items []bookmarkView `json:"items"`
}

type headerView struct {
	Site  string `json:"site"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type desktopView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Host       string   `json:"host"`
	Port       int      `json:"port,omitempty"`
	Users      []string `json:"users"`
	Domain     string   `json:"domain,omitempty"`
	Security   string   `json:"security"`
	IgnoreCert bool     `json:"ignore_cert"`
	Clipboard  string   `json:"clipboard"`
	Layout     string   `json:"layout"`
	Note       string   `json:"note,omitempty"`
}

type directView struct {
	Off        bool   `json:"off"`
	Security   string `json:"security"`
	IgnoreCert bool   `json:"ignore_cert"`
	Clipboard  string `json:"clipboard"`
	Layout     string `json:"layout"`
}

func groupsView(in []store.Group) []groupView {
	out := make([]groupView, 0, len(in))
	for _, g := range in {
		v := groupView{Name: g.Name, Items: make([]bookmarkView, 0, len(g.Items))}
		for _, b := range g.Items {
			v.Items = append(v.Items, bookmarkView{Name: b.Name, URL: b.URL, Note: b.Note})
		}
		out = append(out, v)
	}
	return out
}

func groupsIn(in []groupView) []store.Group {
	var out []store.Group
	for _, g := range in {
		v := store.Group{Name: g.Name}
		for _, b := range g.Items {
			v.Items = append(v.Items, store.Bookmark{Name: b.Name, URL: b.URL, Note: b.Note})
		}
		out = append(out, v)
	}
	return out
}

func headersView(in []store.HeaderRule) []headerView {
	out := make([]headerView, 0, len(in))
	for _, h := range in {
		out = append(out, headerView{Site: h.Site, Name: h.Name, Value: h.Value})
	}
	return out
}

func headersIn(in []headerView) []store.HeaderRule {
	var out []store.HeaderRule
	for _, h := range in {
		out = append(out, store.HeaderRule{Site: h.Site, Name: h.Name, Value: h.Value})
	}
	return out
}

func desktopsView(in []store.RDPTarget) []desktopView {
	out := make([]desktopView, 0, len(in))
	for _, t := range in {
		out = append(out, desktopView{ID: t.ID, Name: t.Name, Host: t.Host, Port: t.Port, Users: t.Users, Domain: t.Domain,
			Security: t.Security, IgnoreCert: t.IgnoreCert, Clipboard: t.Clipboard, Layout: t.Layout, Note: t.Note})
	}
	return out
}

func desktopsIn(in []desktopView) []store.RDPTarget {
	var out []store.RDPTarget
	for _, t := range in {
		out = append(out, store.RDPTarget{ID: t.ID, Name: t.Name, Host: t.Host, Port: t.Port, Users: t.Users, Domain: t.Domain,
			Security: t.Security, IgnoreCert: t.IgnoreCert, Clipboard: t.Clipboard, Layout: t.Layout, Note: t.Note})
	}
	return out
}
