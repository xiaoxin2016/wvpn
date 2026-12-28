package rdp

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xiaoxin2016/wvpn/internal/store"
	"golang.org/x/net/websocket"
)

// connectParams is what the user chose for one connection. The target's own
// settings — where, how securely, which way the clipboard works — come from the
// console and are not among them.
type connectParams struct {
	Username string
	Password string
	Domain   string
	Layout   string
	Timezone string

	Width, Height, DPI int
	ColorDepth         int
	// AutoResize follows the browser window: the desktop is resized when the
	// window is.
	AutoResize bool
	// Scale is for the page only: how much to shrink the desktop to show it.
	Scale float64

	Wallpaper, Theming, FontSmoothing      bool
	FullWindowDrag, DesktopComposition     bool
	MenuAnimations, Lossless, DisableAudio bool

	// Dial, when set, is the address guacd connects to in place of the
	// desktop's host: the one the access policy checked. CertName is then
	// the name the server's certificate is held to.
	Dial, CertName string
}

// Guacamole status codes the gateway reports itself.
const (
	statusServerError   = "512" // 0x0200
	statusUpstreamError = "515" // 0x0203
	statusSessionClosed = "523" // 0x020B
	statusForbidden     = "771" // 0x0303
)

func boolArg(b bool) string {
	if b {
		return "true"
	}
	return ""
}

// connectValues are the RDP parameters for guacd, by name. Anything guacd asks
// for that is not here is sent empty, which leaves it off: no drive, printer,
// recording, remote app or SFTP, whatever a newer guacd may add.
func connectValues(t store.RDPTarget, p connectParams) map[string]string {
	host, port, _ := net.SplitHostPort(t.Address())
	if p.Dial != "" {
		host = p.Dial
	}
	v := map[string]string{
		"cert-name":   p.CertName,
		"hostname":    host,
		"port":        port,
		"username":    p.Username,
		"password":    p.Password,
		"domain":      p.Domain,
		"security":    t.Security,
		"ignore-cert": boolArg(t.IgnoreCert),
		"width":       strconv.Itoa(p.Width),
		"height":      strconv.Itoa(p.Height),
		"dpi":         strconv.Itoa(p.DPI),
		"color-depth": strconv.Itoa(p.ColorDepth),

		"server-layout": p.Layout,
		"timezone":      p.Timezone,
		"client-name":   "WebVPN",

		"enable-wallpaper":           boolArg(p.Wallpaper),
		"enable-theming":             boolArg(p.Theming),
		"enable-font-smoothing":      boolArg(p.FontSmoothing),
		"enable-full-window-drag":    boolArg(p.FullWindowDrag),
		"enable-desktop-composition": boolArg(p.DesktopComposition),
		"enable-menu-animations":     boolArg(p.MenuAnimations),
		"force-lossless":             boolArg(p.Lossless),
		"disable-audio":              boolArg(p.DisableAudio),

		// The policy is enforced twice: by guacd, and by the relay below, which
		// does not depend on guacd knowing these.
		"disable-copy":  boolArg(!t.AllowsCopy()),
		"disable-paste": boolArg(!t.AllowsPaste()),
	}
	if p.AutoResize {
		v["resize-method"] = "display-update"
	}
	return v
}

// handshake opens an RDP connection through guacd and returns the connection
// id once guacd reports it ready.
func handshake(conn net.Conn, r *reader, t store.RDPTarget, p connectParams) (id string, missing []string, err error) {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if _, err := conn.Write(encode("select", "rdp")); err != nil {
		return "", nil, err
	}
	args, err := expect(r, "args")
	if err != nil {
		return "", nil, err
	}
	values := connectValues(t, p)
	reply := make([]string, len(args))
	versioned := false
	asked := map[string]bool{}
	for i, name := range args {
		if i == 0 && strings.HasPrefix(name, "VERSION_") {
			// The protocol version comes first in guacd 1.1 and later; answering
			// with the same one accepts it.
			reply[i] = name
			versioned = true
			continue
		}
		asked[name] = true
		reply[i] = values[name]
	}
	for _, name := range []string{"disable-copy", "disable-paste"} {
		if !asked[name] {
			missing = append(missing, name)
		}
	}
	if p.CertName != "" && !asked["cert-name"] {
		missing = append(missing, "cert-name")
	}

	var out []byte
	out = append(out, encode("size", strconv.Itoa(p.Width), strconv.Itoa(p.Height), strconv.Itoa(p.DPI))...)
	out = append(out, encode("audio")...)
	out = append(out, encode("video")...)
	out = append(out, encode("image", "image/png", "image/jpeg", "image/webp")...)
	if versioned && p.Timezone != "" {
		out = append(out, encode("timezone", p.Timezone)...)
	}
	out = append(out, encode("connect", reply...)...)
	if _, err := conn.Write(out); err != nil {
		return "", nil, err
	}
	ready, err := expect(r, "ready")
	if err != nil {
		return "", nil, err
	}
	if len(ready) > 0 {
		id = ready[0]
	}
	return id, missing, nil
}

// expect reads until the instruction wanted; an error instruction ends it.
func expect(r *reader, opcode string) ([]string, error) {
	for {
		in, err := r.read()
		if err != nil {
			return nil, err
		}
		switch in.opcode {
		case opcode:
			return in.args, nil
		case "error":
			msg := "guacd refused the connection"
			if len(in.args) > 0 {
				msg = in.args[0]
			}
			return nil, errors.New(msg)
		}
	}
}

// relay carries one session between the browser and guacd.
type relay struct {
	ws     *websocket.Conn
	wsMu   sync.Mutex
	guacd  net.Conn
	r      *reader
	target store.RDPTarget

	// paste are the clipboard streams the browser opened that may reach the
	// desktop, by stream index, with how much each has carried. Only the
	// browser goroutine touches it.
	paste map[string]int
	// blocked are guacd's streams that must not reach the browser; copying
	// those carrying clipboard text out to it. Only the guacd goroutine
	// touches them.
	blocked map[string]bool
	copying map[string]bool

	copies, pastes         atomic.Int64
	copyBytes, pasteBytes  atomic.Int64
	upBytes, downBytes     atomic.Int64
	refusedCopy, refusedIn atomic.Int64
}

// maxPasteBytes bounds one paste, in base64 characters.
const maxPasteBytes = 1 << 20

func (rl *relay) send(b []byte) error {
	rl.wsMu.Lock()
	defer rl.wsMu.Unlock()
	_ = rl.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return websocket.Message.Send(rl.ws, string(b))
}

// fromGuacd forwards what guacd sends, batching instructions that arrive
// together into one message.
func (rl *relay) fromGuacd() error {
	var batch []byte
	for {
		in, err := rl.r.read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if rl.allowDown(in) {
			batch = append(batch, in.raw...)
		}
		if len(batch) > 0 && (rl.r.r.Buffered() == 0 || len(batch) > 64<<10) {
			if err := rl.send(batch); err != nil {
				return err
			}
			rl.downBytes.Add(int64(len(batch)))
			batch = batch[:0]
		}
	}
}

// allowDown decides what of guacd's output reaches the browser.
func (rl *relay) allowDown(in *instruction) bool {
	switch in.opcode {
	case "clipboard":
		if len(in.args) < 2 {
			return false
		}
		if !rl.target.AllowsCopy() || !isText(in.args[1]) {
			rl.blocked[in.args[0]] = true
			rl.refusedCopy.Add(1)
			return false
		}
		rl.copies.Add(1)
		rl.copying[in.args[0]] = true
		return true
	case "file", "pipe", "filesystem", "body":
		// No drive, printer or pipe is ever enabled; nothing of the kind is
		// passed on should guacd offer it regardless.
		if len(in.args) > 0 {
			rl.blocked[in.args[0]] = true
		}
		return false
	case "blob", "end":
		if len(in.args) > 0 && rl.blocked[in.args[0]] {
			if in.opcode == "end" {
				delete(rl.blocked, in.args[0])
			}
			return false
		}
		if len(in.args) > 0 && rl.copying[in.args[0]] {
			if in.opcode == "end" {
				delete(rl.copying, in.args[0])
			} else if len(in.args) > 1 {
				rl.copyBytes.Add(int64(len(in.args[1])))
			}
		}
		return true
	}
	return true
}

// fromBrowser forwards what the browser may send.
func (rl *relay) fromBrowser() error {
	rl.ws.MaxPayloadBytes = 4 << 20
	for {
		var msg string
		if err := websocket.Message.Receive(rl.ws, &msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		ins, err := parseMessage(msg)
		if err != nil {
			return err
		}
		var up []byte
		for _, in := range ins {
			ok, reply := rl.allowUp(in)
			if reply != nil {
				if err := rl.send(reply); err != nil {
					return err
				}
			}
			if ok {
				up = append(up, in.raw...)
			}
		}
		if len(up) > 0 {
			rl.upBytes.Add(int64(len(up)))
			if _, err := rl.guacd.Write(up); err != nil {
				return err
			}
		}
	}
}

// allowUp decides what of the browser's input reaches guacd, and what, if
// anything, to answer the browser directly.
func (rl *relay) allowUp(in *instruction) (bool, []byte) {
	switch in.opcode {
	case "":
		// The tunnel's own keep-alive: answered here, never passed on.
		if len(in.args) > 0 && in.args[0] == "ping" {
			return false, in.raw
		}
		return false, nil
	case "key":
		return len(in.args) == 2 && allInts(in.args), nil
	case "mouse":
		return len(in.args) >= 3 && allInts(in.args[:3]), nil
	case "size":
		if len(in.args) < 2 || !allInts(in.args) {
			return false, nil
		}
		w, _ := strconv.Atoi(in.args[0])
		h, _ := strconv.Atoi(in.args[1])
		return w > 0 && h > 0 && w <= maxDimension && h <= maxDimension, nil
	case "sync", "ack", "nop", "disconnect":
		return true, nil
	case "clipboard":
		if len(in.args) < 2 {
			return false, nil
		}
		if !rl.target.AllowsPaste() || !isText(in.args[1]) {
			rl.refusedIn.Add(1)
			return false, encode("ack", in.args[0], "clipboard disabled", statusForbidden)
		}
		rl.paste[in.args[0]] = 0
		rl.pastes.Add(1)
		return true, nil
	case "blob", "end":
		if len(in.args) == 0 {
			return false, nil
		}
		n, ok := rl.paste[in.args[0]]
		if !ok {
			return false, nil // only streams the browser may open
		}
		if in.opcode == "end" {
			delete(rl.paste, in.args[0])
			return true, nil
		}
		if len(in.args) < 2 {
			return false, nil
		}
		n += len(in.args[1])
		if n > maxPasteBytes {
			return false, nil
		}
		rl.paste[in.args[0]] = n
		rl.pasteBytes.Add(int64(len(in.args[1])))
		return true, nil
	}
	// Anything else — file uploads, pipes, arguments changed mid-session — is
	// not something this gateway offers.
	return false, nil
}

const maxDimension = 8192

func allInts(args []string) bool {
	for _, a := range args {
		if _, err := strconv.Atoi(a); err != nil {
			return false
		}
	}
	return true
}

func isText(mimetype string) bool {
	m := strings.ToLower(strings.TrimSpace(mimetype))
	return m == "text/plain" || strings.HasPrefix(m, "text/plain;")
}

func errorInstruction(msg, code string) []byte { return encode("error", msg, code) }

func (rl *relay) summary() string {
	return fmt.Sprintf("up %s, down %s, copied %d (%s), pasted %d (%s), refused copy %d, refused paste %d",
		size(rl.upBytes.Load()), size(rl.downBytes.Load()),
		rl.copies.Load(), size(rl.copyBytes.Load()*3/4), rl.pastes.Load(), size(rl.pasteBytes.Load()*3/4),
		rl.refusedCopy.Load(), rl.refusedIn.Load())
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
