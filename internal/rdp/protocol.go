// Package rdp gives signed-in users remote desktops in the browser.
//
// The RDP itself is spoken by guacd, the proxy daemon of Apache Guacamole,
// whose RDP support is built on FreeRDP. The gateway starts guacd as a child
// process listening on loopback only, and stands between it and the browser:
// it decides who may reach which desktop, performs the Guacamole handshake
// itself with values it chose (the user's credentials go nowhere else), and
// relays the session through a filter that enforces the clipboard policy and
// drops everything else a browser has no business sending.
package rdp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The Guacamole protocol is a stream of instructions, each a comma-separated
// list of elements ending in a semicolon. Every element carries its length in
// front: "4.size,4.1024,3.768;". Lengths count Unicode code points, not bytes.

// instruction is one parsed instruction. raw is its exact encoding as read, so
// relaying it needs no re-encoding.
type instruction struct {
	opcode string
	args   []string
	raw    []byte
}

// Limits on what is read. guacd sends image data in blobs of a few KiB; the
// largest legitimate elements are clipboard text and handshake values.
const (
	maxElementRunes = 8 << 20
	maxElements     = 128
)

var errProtocol = errors.New("rdp: malformed Guacamole instruction")

// encode builds an instruction.
func encode(opcode string, args ...string) []byte {
	var b strings.Builder
	writeElement(&b, opcode)
	for _, a := range args {
		b.WriteByte(',')
		writeElement(&b, a)
	}
	b.WriteByte(';')
	return []byte(b.String())
}

func writeElement(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(utf8.RuneCountInString(s)))
	b.WriteByte('.')
	b.WriteString(s)
}

// reader parses instructions from a stream.
type reader struct {
	r   *bufio.Reader
	buf []byte
}

func newReader(r io.Reader) *reader {
	return &reader{r: bufio.NewReaderSize(r, 64<<10)}
}

// read returns the next instruction. The stream may end between
// instructions, not within one.
func (p *reader) read() (*instruction, error) {
	in, err := p.readOne()
	if errors.Is(err, io.EOF) && len(p.buf) > 0 {
		err = io.ErrUnexpectedEOF
	}
	return in, err
}

func (p *reader) readOne() (*instruction, error) {
	p.buf = p.buf[:0]
	var elems []string
	for {
		n, err := p.length()
		if err != nil {
			return nil, err
		}
		start := len(p.buf)
		if err := p.runes(n); err != nil {
			return nil, err
		}
		elems = append(elems, string(p.buf[start:]))
		if len(elems) > maxElements {
			return nil, errProtocol
		}
		sep, err := p.r.ReadByte()
		if err != nil {
			return nil, err
		}
		p.buf = append(p.buf, sep)
		switch sep {
		case ',':
			continue
		case ';':
			raw := append([]byte(nil), p.buf...)
			return &instruction{opcode: elems[0], args: elems[1:], raw: raw}, nil
		default:
			return nil, errProtocol
		}
	}
}

// length reads an element's length and the dot after it.
func (p *reader) length() (int, error) {
	n, digits := 0, 0
	for {
		c, err := p.r.ReadByte()
		if err != nil {
			if digits > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		p.buf = append(p.buf, c)
		switch {
		case c >= '0' && c <= '9':
			n = n*10 + int(c-'0')
			digits++
			if n > maxElementRunes {
				return 0, errProtocol
			}
		case c == '.' && digits > 0:
			return n, nil
		default:
			return 0, errProtocol
		}
	}
}

// runes appends exactly n code points to the buffer. Image data is base64,
// so the common case is n bytes read in one go.
func (p *reader) runes(n int) error {
	for n > 0 {
		start := len(p.buf)
		p.buf = append(p.buf, make([]byte, n)...)
		if _, err := io.ReadFull(p.r, p.buf[start:]); err != nil {
			return unexpected(err)
		}
		// Finish a code point the read cut in half.
		for !utf8.FullRune(p.buf[lastRuneStart(p.buf, start):]) {
			c, err := p.r.ReadByte()
			if err != nil {
				return unexpected(err)
			}
			p.buf = append(p.buf, c)
		}
		got := utf8.RuneCount(p.buf[start:])
		if !utf8.Valid(p.buf[start:]) {
			return errProtocol
		}
		n -= got
	}
	return nil
}

// lastRuneStart finds where the final, possibly incomplete, code point in
// b[from:] begins.
func lastRuneStart(b []byte, from int) int {
	i := len(b) - 1
	for i > from && !utf8.RuneStart(b[i]) {
		i--
	}
	return i
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// parseMessage splits a WebSocket message from the browser into instructions.
// The browser sends whole instructions, one or more to a message.
func parseMessage(msg string) ([]*instruction, error) {
	var out []*instruction
	r := &reader{r: bufio.NewReader(strings.NewReader(msg))}
	for {
		in, err := r.read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errProtocol, err)
		}
		out = append(out, in)
	}
}
