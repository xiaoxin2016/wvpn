package rdp

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xiaoxin2016/wvpn/internal/store"
	"golang.org/x/net/websocket"
)

//go:embed assets/rdp.html assets/rdp.js assets/guacamole-common.js
var assets embed.FS

var pageTmpl = template.Must(template.ParseFS(assets, "assets/rdp.html"))

// Identity says who a request is from.
type Identity interface {
	User(r *http.Request) (email string, admin bool, ok bool)
}

// Options configures a Handler.
type Options struct {
	Store    *store.Store
	Daemon   *Daemon
	Identity Identity
	// CheckTarget applies the operator's command-line host policy to a
	// target's address before guacd is asked to connect to it.
	CheckTarget func(ctx context.Context, host string) error
	ClientIP    func(*http.Request) string
	Logger      *log.Logger
}

// Handler serves the remote desktop pages and the tunnel behind them.
type Handler struct {
	opts Options
	log  *log.Logger

	mu      sync.Mutex
	tickets map[string]*ticket
	active  map[string]int // live tunnels per account

	guacJS, guacJSGzip []byte
}

// ticket carries a connection request from the form to the tunnel. The
// credentials ride in it for a few seconds and never in a URL, where a proxy
// in front would write them to its access log.
type ticket struct {
	email   string
	target  store.RDPTarget
	params  connectParams
	expires time.Time
}

const (
	ticketTTL         = 30 * time.Second
	maxTickets        = 1000
	maxTunnelsPerUser = 5
	// liveCheck is how often a running session checks its sign-in is still
	// valid: signing out, or an administrator revoking the session, ends the
	// desktop with it.
	liveCheck = 10 * time.Second
)

// New builds a Handler.
func New(o Options) *Handler {
	h := &Handler{opts: o, log: o.Logger, tickets: map[string]*ticket{}, active: map[string]int{}}
	if h.log == nil {
		h.log = log.Default()
	}
	h.guacJS, _ = assets.ReadFile("assets/guacamole-common.js")
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(h.guacJS)
	zw.Close()
	h.guacJSGzip = buf.Bytes()
	return h
}

// Routes registers the handler's paths, each wrapped by wrap: the caller
// decides that they answer only on the gateway's own host, to signed-in users.
func (h *Handler) Routes(mux *http.ServeMux, wrap func(http.Handler) http.Handler) {
	route := func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, wrap(fn)) }
	route("GET /rdp/{$}", h.servePage)
	route("GET /rdp/api/targets", h.serveTargets)
	route("POST /rdp/api/connect", h.serveConnect)
	route("GET /rdp/api/status", h.serveStatus)
	route("GET /rdp/tunnel", h.serveTunnel)
	route("GET /rdp/assets/rdp.js", h.serveAsset("assets/rdp.js"))
	route("GET /rdp/assets/guacamole-common.js", h.serveGuacJS)
}

// Desktop is a target as a user sees it.
type Desktop struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Note      string `json:"note,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Layout    string `json:"layout"`
	Clipboard string `json:"clipboard"`
}

// Desktops lists what an account may open, for the portal.
func (h *Handler) Desktops(email string) []Desktop {
	var out []Desktop
	for _, t := range h.opts.Store.RDPTargetsFor(email) {
		out = append(out, Desktop{ID: t.ID, Name: t.Name, Note: t.Note, Domain: t.Domain, Layout: t.Layout, Clipboard: t.Clipboard})
	}
	return out
}

type pageData struct {
	Desktop Desktop
	Email   string
	Layouts []store.RDPLayout
	Config  string
}

func (h *Handler) servePage(w http.ResponseWriter, r *http.Request) {
	email, _, ok := h.opts.Identity.User(r)
	if !ok {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	t, ok := h.opts.Store.RDPTarget(r.URL.Query().Get("t"), email)
	if !ok {
		http.Error(w, "没有这个远程桌面，或您无权使用。", http.StatusNotFound)
		return
	}
	d := Desktop{ID: t.ID, Name: t.Name, Note: t.Note, Domain: t.Domain, Layout: t.Layout, Clipboard: t.Clipboard}
	cfg, _ := json.Marshal(map[string]any{"id": t.ID, "name": t.Name, "domain": t.Domain, "layout": t.Layout,
		"copy": t.AllowsCopy(), "paste": t.AllowsPaste()})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
	if err := pageTmpl.Execute(w, pageData{Desktop: d, Email: email, Layouts: store.RDPLayouts, Config: string(cfg)}); err != nil {
		h.log.Printf("rdp: rendering page: %v", err)
	}
}

func (h *Handler) serveTargets(w http.ResponseWriter, r *http.Request) {
	email, _, ok := h.opts.Identity.User(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "desktops": h.Desktops(email)})
}

// serveStatus tells administrators how guacd is doing.
func (h *Handler) serveStatus(w http.ResponseWriter, r *http.Request) {
	if _, admin, ok := h.opts.Identity.User(r); !ok || !admin {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false})
		return
	}
	// With a desktop configured, guacd should be running: starting it here
	// lets the console show at once whether it can, rather than when the
	// first user tries.
	if st := h.opts.Daemon.Status(); st["state"] == "idle" && len(h.opts.Store.Get().RDP) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		_, _ = h.opts.Daemon.Start(ctx)
		cancel()
	}
	st := h.opts.Daemon.Status()
	st["ok"] = true
	h.mu.Lock()
	n := 0
	for _, c := range h.active {
		n += c
	}
	h.mu.Unlock()
	st["sessions"] = n
	writeJSON(w, http.StatusOK, st)
}

type connectRequest struct {
	Target   string `json:"target"`
	Username string `json:"username"`
	Password string `json:"password"`
	Domain   string `json:"domain"`
	Layout   string `json:"layout"`
	Timezone string `json:"timezone"`

	Width      int  `json:"width"`
	Height     int  `json:"height"`
	DPI        int  `json:"dpi"`
	ColorDepth int  `json:"color_depth"`
	AutoResize bool `json:"auto_resize"`

	Wallpaper          bool `json:"wallpaper"`
	Theming            bool `json:"theming"`
	FontSmoothing      bool `json:"font_smoothing"`
	FullWindowDrag     bool `json:"full_window_drag"`
	DesktopComposition bool `json:"desktop_composition"`
	MenuAnimations     bool `json:"menu_animations"`
	Lossless           bool `json:"lossless"`
	Audio              bool `json:"audio"`
}

func (req connectRequest) params() (connectParams, error) {
	p := connectParams{
		Username: strings.TrimSpace(req.Username), Password: req.Password,
		Domain: strings.TrimSpace(req.Domain), Layout: req.Layout, Timezone: req.Timezone,
		Width: req.Width, Height: req.Height, DPI: req.DPI, ColorDepth: req.ColorDepth, AutoResize: req.AutoResize,
		Wallpaper: req.Wallpaper, Theming: req.Theming, FontSmoothing: req.FontSmoothing,
		FullWindowDrag: req.FullWindowDrag, DesktopComposition: req.DesktopComposition,
		MenuAnimations: req.MenuAnimations, Lossless: req.Lossless, DisableAudio: !req.Audio,
	}
	switch {
	case p.Username == "" || utf8.RuneCountInString(p.Username) > 256 || strings.ContainsAny(p.Username, "\x00\r\n"):
		return p, errors.New("请输入远程桌面的用户名")
	case len(p.Password) > 512 || strings.ContainsRune(p.Password, 0):
		return p, errors.New("密码不合法")
	case utf8.RuneCountInString(p.Domain) > 255 || strings.ContainsAny(p.Domain, "\x00\r\n"):
		return p, errors.New("域名不合法")
	case !store.ValidRDPLayout(p.Layout):
		return p, errors.New("未知的键盘布局")
	case p.Width < 320 || p.Height < 240 || p.Width > maxDimension || p.Height > maxDimension:
		return p, errors.New("分辨率不合法")
	case p.DPI < 72 || p.DPI > 480:
		return p, errors.New("DPI 不合法")
	}
	switch p.ColorDepth {
	case 8, 16, 24, 32:
	default:
		return p, errors.New("颜色深度不合法")
	}
	if !validTimezone(p.Timezone) {
		p.Timezone = ""
	}
	return p, nil
}

// validTimezone accepts IANA names such as Asia/Shanghai.
func validTimezone(tz string) bool {
	if tz == "" || len(tz) > 64 {
		return false
	}
	for _, c := range tz {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_+-", c)) {
			return false
		}
	}
	return true
}

// serveConnect checks a connection request and hands back a ticket for the
// tunnel.
func (h *Handler) serveConnect(w http.ResponseWriter, r *http.Request) {
	email, _, ok := h.opts.Identity.User(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "登录已失效，请刷新页面"})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad origin"})
		return
	}
	var req connectRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式不正确"})
		return
	}
	t, ok := h.opts.Store.RDPTarget(req.Target, email)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "没有这个远程桌面，或您无权使用"})
		return
	}
	p, err := req.params()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	id := randomToken()
	now := time.Now()
	h.mu.Lock()
	for k, tk := range h.tickets {
		if now.After(tk.expires) {
			delete(h.tickets, k)
		}
	}
	if len(h.tickets) >= maxTickets {
		h.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "服务繁忙，请稍后再试"})
		return
	}
	h.tickets[id] = &ticket{email: email, target: t, params: p, expires: now.Add(ticketTTL)}
	h.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": id})
}

func (h *Handler) takeTicket(id, email string) (*ticket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	tk, ok := h.tickets[id]
	delete(h.tickets, id) // one tunnel per ticket
	if !ok || time.Now().After(tk.expires) || tk.email != email {
		return nil, false
	}
	return tk, true
}

// serveTunnel is the WebSocket the browser's Guacamole client talks to.
func (h *Handler) serveTunnel(w http.ResponseWriter, r *http.Request) {
	email, _, ok := h.opts.Identity.User(r)
	if !ok {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	tk, ok := h.takeTicket(r.URL.Query().Get("ticket"), email)
	if !ok {
		http.Error(w, "ticket expired", http.StatusForbidden)
		return
	}
	srv := websocket.Server{
		Handshake: func(cfg *websocket.Config, r *http.Request) error {
			// A page on another origin — including a proxied site under the
			// path modes, which cannot be told apart here — has no business
			// opening a desktop; the browser's Origin header says where it is.
			if !sameOrigin(r) || r.Header.Get("Origin") == "" {
				return errors.New("bad origin")
			}
			for _, p := range cfg.Protocol {
				if p == "guacamole" {
					cfg.Protocol = []string{"guacamole"}
					return nil
				}
			}
			return errors.New("the guacamole subprotocol is required")
		},
		Handler: func(ws *websocket.Conn) { h.run(ws, r, email, tk) },
	}
	srv.ServeHTTP(w, r)
}

// run is one desktop session, from guacd's handshake to either side hanging up.
func (h *Handler) run(ws *websocket.Conn, r *http.Request, email string, tk *ticket) {
	defer ws.Close()
	ip := r.RemoteAddr
	if h.opts.ClientIP != nil {
		ip = h.opts.ClientIP(r)
	}
	t, p := tk.target, tk.params
	tk.params.Password = ""
	who := fmt.Sprintf("%s → %q (%s) from %s", email, t.Name, t.Address(), ip)
	refuse := func(msg, code, why string) {
		h.log.Printf("rdp: %s refused: %s", who, why)
		rl := &relay{ws: ws}
		_ = rl.send(errorInstruction(msg, code))
	}

	h.mu.Lock()
	if h.active[email] >= maxTunnelsPerUser {
		h.mu.Unlock()
		refuse(fmt.Sprintf("同时打开的远程桌面最多 %d 个", maxTunnelsPerUser), statusForbidden, "too many sessions")
		return
	}
	h.active[email]++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.active[email]--; h.active[email] <= 0 {
			delete(h.active, email)
		}
		h.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if h.opts.CheckTarget != nil {
		if err := h.opts.CheckTarget(ctx, t.Host); err != nil {
			refuse("网关策略不允许连接这台主机", statusForbidden, err.Error())
			return
		}
	}
	addr, err := h.opts.Daemon.Start(ctx)
	if err != nil {
		refuse("远程桌面服务（guacd）不可用，请联系管理员", statusServerError, err.Error())
		return
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		refuse("远程桌面服务（guacd）不可用，请联系管理员", statusServerError, err.Error())
		return
	}
	defer conn.Close()
	gr := newReader(conn)
	connID, missing, err := handshake(conn, gr, t, p)
	p.Password = ""
	if err != nil {
		refuse("无法建立远程桌面连接", statusUpstreamError, "guacd handshake: "+err.Error())
		return
	}
	if len(missing) > 0 && (!t.AllowsCopy() || !t.AllowsPaste()) {
		h.log.Printf("rdp: guacd does not know %s; the gateway alone enforces the clipboard policy", strings.Join(missing, ", "))
	}

	rl := &relay{ws: ws, guacd: conn, r: gr, target: t, paste: map[string]int{}, blocked: map[string]bool{}, copying: map[string]bool{}}
	// The browser's tunnel opens on its first instruction: the connection id.
	if err := rl.send(encode("", connID)); err != nil {
		return
	}
	began := time.Now()
	h.log.Printf("rdp: %s connected as %q (%dx%d, %d bpp, layout %s, clipboard %s)",
		who, p.Username, p.Width, p.Height, p.ColorDepth, p.Layout, t.Clipboard)

	done := make(chan string, 3)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		if err := rl.fromGuacd(); err != nil {
			done <- "guacd: " + err.Error()
		} else {
			done <- "the desktop closed the connection"
		}
	}()
	go func() {
		if err := rl.fromBrowser(); err != nil {
			done <- "browser: " + err.Error()
		} else {
			done <- "the browser closed the connection"
		}
	}()
	go func() {
		tick := time.NewTicker(liveCheck)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				if _, _, ok := h.opts.Identity.User(r); !ok {
					_ = rl.send(errorInstruction("网关登录已失效，远程桌面已断开", statusSessionClosed))
					done <- "the gateway session ended"
					return
				}
				if _, ok := h.opts.Store.RDPTarget(t.ID, email); !ok {
					_ = rl.send(errorInstruction("您已无权使用这个远程桌面", statusForbidden))
					done <- "access to the desktop was withdrawn"
					return
				}
			case <-stop:
				return
			}
		}
	}()
	why := <-done
	conn.Close()
	ws.Close()
	h.log.Printf("rdp: %s disconnected after %s: %s; %s", who, time.Since(began).Round(time.Second), why, rl.summary())
}

func (h *Handler) serveAsset(name string) http.HandlerFunc {
	data, _ := assets.ReadFile(name)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeContent(w, r, name, startTime, bytes.NewReader(data))
	}
}

var startTime = time.Now()

func (h *Handler) serveGuacJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Vary", "Accept-Encoding")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(h.guacJSGzip)
		return
	}
	w.Write(h.guacJS)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
