package store

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// RDPTarget is a remote desktop the console offers to some of its users.
//
// Only what decides who may reach the machine, and how safely, lives here.
// Credentials do not: the user types them for each connection and the gateway
// keeps them no longer than it takes to hand them to guacd. How the desktop
// looks is the user's choice at connect time.
type RDPTarget struct {
	// ID names the target in URLs. The console assigns it once and it does not
	// change when the target is renamed.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Host is a host name or IP address, Port the RDP port (3389 if zero).
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	// Users are account patterns, as in the sign-in allowlist, of those who
	// may use this desktop. "*" means everyone who may sign in.
	Users []string `json:"users"`
	// Domain is filled in for the user, who may change it.
	Domain string `json:"domain,omitempty"`
	// Security is the RDP security mode: RDPSecurityAny lets the two ends
	// negotiate; nla, tls and rdp insist on one.
	Security string `json:"security"`
	// IgnoreCert accepts whatever certificate the RDP server presents. Without
	// it, a server whose certificate the gateway host does not trust is refused.
	IgnoreCert bool `json:"ignore_cert"`
	// Clipboard is which way plain text may cross: RDPClipboardBoth, In (from
	// the user's computer into the desktop), Out (from the desktop to the
	// user's computer), or None.
	Clipboard string `json:"clipboard"`
	// Layout is the keyboard layout the desktop expects, offered as the
	// default; the user may pick another.
	Layout string `json:"layout"`
	Note   string `json:"note,omitempty"`
}

// RDPDirect governs remote desktops users open by typing a host into the
// portal's address bar instead of picking one the console lists. Which hosts
// they may reach is the access policy's business, as for web sites; this says
// how those connections are made.
type RDPDirect struct {
	// Off stops users from typing a host: only listed desktops can be opened.
	Off        bool   `json:"off"`
	Security   string `json:"security"`
	IgnoreCert bool   `json:"ignore_cert"`
	Clipboard  string `json:"clipboard"`
	Layout     string `json:"layout"`
}

// Target is the settings a typed host gets.
func (d RDPDirect) Target(host string, port int) RDPTarget {
	return RDPTarget{Name: host, Host: host, Port: port, Users: []string{"*"},
		Security: d.Security, IgnoreCert: d.IgnoreCert, Clipboard: d.Clipboard, Layout: d.Layout}
}

func normalizeRDPDirect(d RDPDirect) RDPDirect {
	d.Security = strings.ToLower(strings.TrimSpace(d.Security))
	if d.Security == "" {
		d.Security = RDPSecurityAny
	}
	d.Clipboard = strings.ToLower(strings.TrimSpace(d.Clipboard))
	if d.Clipboard == "" {
		d.Clipboard = RDPClipboardBoth
	}
	d.Layout = strings.ToLower(strings.TrimSpace(d.Layout))
	if d.Layout == "" {
		d.Layout = DefaultRDPLayout
	}
	return d
}

func validateRDPDirect(d RDPDirect) error {
	switch d.Security {
	case RDPSecurityAny, RDPSecurityNLA, RDPSecurityTLS, RDPSecurityRDP:
	default:
		return fmt.Errorf("直连主机：未知的安全模式 %q", d.Security)
	}
	switch d.Clipboard {
	case RDPClipboardBoth, RDPClipboardIn, RDPClipboardOut, RDPClipboardNone:
	default:
		return fmt.Errorf("直连主机：未知的剪贴板设置 %q", d.Clipboard)
	}
	if !ValidRDPLayout(d.Layout) {
		return fmt.Errorf("直连主机：未知的键盘布局 %q", d.Layout)
	}
	return nil
}

// ParseRDPAddress reads what a user typed as a remote desktop's address:
// "host" or "host:port", a bracketed IPv6 address allowed.
func ParseRDPAddress(in string) (host string, port int, err error) {
	in = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(in)), "rdp://"))
	in = strings.TrimSuffix(in, "/")
	host = in
	if h, p, e := net.SplitHostPort(in); e == nil {
		host = h
		if _, e := fmt.Sscan(p, &port); e != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("端口 %q 不合法", p)
		}
	}
	host = strings.Trim(host, "[]")
	if err := validateRDPHost(host); err != nil {
		return "", 0, err
	}
	if port == DefaultRDPPort {
		port = 0
	}
	return host, port, nil
}

// RDPDirectSettings returns how typed hosts are connected to.
func (s *Store) RDPDirectSettings() RDPDirect {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.RDPDirect
}

const (
	RDPSecurityAny = "any"
	RDPSecurityNLA = "nla"
	RDPSecurityTLS = "tls"
	RDPSecurityRDP = "rdp"

	RDPClipboardBoth = "both"
	RDPClipboardIn   = "in"
	RDPClipboardOut  = "out"
	RDPClipboardNone = "none"

	DefaultRDPLayout = "en-us-qwerty"
	DefaultRDPPort   = 3389

	MaxRDPTargets = 500
)

// RDPLayout is a keyboard layout guacd knows.
type RDPLayout struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RDPLayouts are the keyboard layouts guacd knows, with their names in the
// console. guacd 1.3 and later have all of them.
var RDPLayouts = []RDPLayout{
	{"en-us-qwerty", "美式英语 (US)"},
	{"en-gb-qwerty", "英式英语 (UK)"},
	{"ja-jp-qwerty", "日语"},
	{"de-de-qwertz", "德语"},
	{"de-ch-qwertz", "瑞士德语"},
	{"fr-fr-azerty", "法语"},
	{"fr-be-azerty", "比利时法语"},
	{"fr-ch-qwertz", "瑞士法语"},
	{"it-it-qwerty", "意大利语"},
	{"es-es-qwerty", "西班牙语"},
	{"es-latam-qwerty", "拉丁美洲西班牙语"},
	{"pt-br-qwerty", "巴西葡萄牙语"},
	{"sv-se-qwerty", "瑞典语"},
	{"da-dk-qwerty", "丹麦语"},
	{"hu-hu-qwertz", "匈牙利语"},
	{"tr-tr-qwerty", "土耳其语"},
	{"failsafe", "通用 (Unicode)"},
}

// ValidRDPLayout reports whether guacd knows a layout.
func ValidRDPLayout(id string) bool {
	for _, l := range RDPLayouts {
		if l.ID == id {
			return true
		}
	}
	return false
}

// Address is where guacd connects.
func (t RDPTarget) Address() string {
	port := t.Port
	if port == 0 {
		port = DefaultRDPPort
	}
	return net.JoinHostPort(t.Host, fmt.Sprint(port))
}

// AllowsCopy reports whether text may leave the desktop for the user's
// computer; AllowsPaste whether it may go the other way.
func (t RDPTarget) AllowsCopy() bool {
	return t.Clipboard == RDPClipboardBoth || t.Clipboard == RDPClipboardOut
}

func (t RDPTarget) AllowsPaste() bool {
	return t.Clipboard == RDPClipboardBoth || t.Clipboard == RDPClipboardIn
}

// Permits reports whether an account may use the target.
func (t RDPTarget) Permits(email string) bool { return matchAny(t.Users, email) }

func normalizeRDPTargets(in []RDPTarget) []RDPTarget {
	out := make([]RDPTarget, 0, len(in))
	for _, t := range in {
		t.ID = strings.ToLower(strings.TrimSpace(t.ID))
		t.Name = strings.TrimSpace(t.Name)
		t.Host = strings.ToLower(strings.Trim(strings.TrimSpace(t.Host), "[]"))
		t.Users = cleanPatterns(t.Users)
		t.Domain = strings.TrimSpace(t.Domain)
		t.Note = strings.TrimSpace(t.Note)
		t.Security = strings.ToLower(strings.TrimSpace(t.Security))
		if t.Security == "" {
			t.Security = RDPSecurityAny
		}
		t.Clipboard = strings.ToLower(strings.TrimSpace(t.Clipboard))
		if t.Clipboard == "" {
			// An entry that does not say gets the closed setting, not the open one.
			t.Clipboard = RDPClipboardNone
		}
		t.Layout = strings.ToLower(strings.TrimSpace(t.Layout))
		if t.Layout == "" {
			t.Layout = DefaultRDPLayout
		}
		if t.Port == DefaultRDPPort {
			t.Port = 0
		}
		if t.Name == "" && t.Host == "" && len(t.Users) == 0 {
			continue // a row the editor left blank
		}
		if t.ID == "" {
			t.ID = newRDPID()
		}
		out = append(out, t)
	}
	return out
}

func newRDPID() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return hex.EncodeToString(b)
}

func validateRDPTargets(targets []RDPTarget) error {
	if len(targets) > MaxRDPTargets {
		return fmt.Errorf("远程桌面最多 %d 个", MaxRDPTargets)
	}
	seen := map[string]bool{}
	for i, t := range targets {
		where := fmt.Sprintf("远程桌面第 %d 个", i+1)
		if t.Name != "" {
			where = fmt.Sprintf("远程桌面「%s」", t.Name)
		}
		if t.ID == "" || len(t.ID) > 32 || strings.Trim(t.ID, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return fmt.Errorf("%s：标识 %q 不合法", where, t.ID)
		}
		if seen[t.ID] {
			return fmt.Errorf("%s：标识 %q 与其他远程桌面重复", where, t.ID)
		}
		seen[t.ID] = true
		if t.Name == "" {
			return fmt.Errorf("%s：名称不能为空", where)
		}
		if utf8.RuneCountInString(t.Name) > 64 || utf8.RuneCountInString(t.Note) > 200 {
			return fmt.Errorf("%s：名称最多 64 个字，备注最多 200 个字", where)
		}
		if err := validateRDPHost(t.Host); err != nil {
			return fmt.Errorf("%s：%w", where, err)
		}
		if t.Port < 0 || t.Port > 65535 {
			return fmt.Errorf("%s：端口需在 1 到 65535 之间", where)
		}
		if len(t.Users) == 0 {
			return fmt.Errorf("%s：请填写允许使用的账号（* 表示所有可以登录网关的账号）", where)
		}
		for _, p := range t.Users {
			if !patternRe.MatchString(p) {
				return fmt.Errorf("%s：%q 不是合法的账号匹配式", where, p)
			}
		}
		if len(t.Domain) > 255 || strings.ContainsAny(t.Domain, "\x00\r\n") {
			return fmt.Errorf("%s：Windows 域名不合法", where)
		}
		switch t.Security {
		case RDPSecurityAny, RDPSecurityNLA, RDPSecurityTLS, RDPSecurityRDP:
		default:
			return fmt.Errorf("%s：未知的安全模式 %q", where, t.Security)
		}
		switch t.Clipboard {
		case RDPClipboardBoth, RDPClipboardIn, RDPClipboardOut, RDPClipboardNone:
		default:
			return fmt.Errorf("%s：未知的剪贴板设置 %q", where, t.Clipboard)
		}
		if !ValidRDPLayout(t.Layout) {
			return fmt.Errorf("%s：未知的键盘布局 %q", where, t.Layout)
		}
	}
	return nil
}

func validateRDPHost(h string) error {
	if h == "" {
		return fmt.Errorf("主机地址不能为空")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if strings.Contains(h, ":") || strings.Contains(h, "/") {
		return fmt.Errorf("主机地址 %q 不合法：只填主机名或 IP，端口单独填写", h)
	}
	if !domainRe.MatchString(h) && !hostLabelRe.MatchString(h) {
		return fmt.Errorf("主机地址 %q 不合法", h)
	}
	return nil
}

// RDPTarget returns the target with an ID, if the account may use it.
func (s *Store) RDPTarget(id, email string) (RDPTarget, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.cfg.RDP {
		if t.ID == id && t.Permits(email) {
			return t, true
		}
	}
	return RDPTarget{}, false
}

// RDPTargetsFor lists the targets an account may use.
func (s *Store) RDPTargetsFor(email string) []RDPTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []RDPTarget
	for _, t := range s.cfg.RDP {
		if t.Permits(email) {
			t.Users = append([]string(nil), t.Users...)
			out = append(out, t)
		}
	}
	return out
}
