package lib

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/R0X4R/smuggler/pkg"
	"golang.org/x/net/http2/hpack"
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

const (
	frameData         = 0x0
	frameHeaders      = 0x1
	frameRSTStream    = 0x3
	frameSettings     = 0x4
	framePing         = 0x6
	frameGoAway       = 0x7
	frameWindowUpdate = 0x8
	frameContinuation = 0x9

	flagEndStream  = 0x1
	flagAck        = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20
)

// H2Response is what one stream returned.
type H2Response struct {
	Stream  uint32
	Status  int
	Headers map[string]string
	Fields  []pkg.Header
	Body    []byte
	Done    bool
	Reset   bool
}

// H2Conn speaks HTTP/2 over a raw connection with hand-built frames.
type H2Conn struct {
	conn      net.Conn
	scheme    string
	authority string
	next      uint32
	timeout   time.Duration
	decoder   *hpack.Decoder
	curStream uint32
	streams   map[uint32]*H2Response
	frag      map[uint32][]byte
}

// DialH2 opens an HTTP/2 connection using ALPN over TLS or h2c prior knowledge.
func DialH2(t *pkg.Target, timeout time.Duration, insecure bool) (*H2Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(t.Host, t.Port)
	var (
		c   net.Conn
		err error
	)
	if t.TLS {
		c, err = dialH2TLS(t, d, addr, timeout, insecure, []string{"h2"})
		if err != nil {
			// Hidden HTTP/2 support: retry without ALPN when the server rejects h2 negotiation.
			c, err = dialH2TLS(t, d, addr, timeout, insecure, nil)
		}
	} else {
		c, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}

	h := &H2Conn{
		conn:      c,
		scheme:    t.Scheme,
		authority: t.HostHeader,
		timeout:   timeout,
		streams:   make(map[uint32]*H2Response),
		frag:      make(map[uint32][]byte),
	}
	h.decoder = hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		r := h.stream(h.curStream)
		if f.Name == ":status" {
			r.Status, _ = strconv.Atoi(f.Value)
			return
		}
		if strings.HasPrefix(f.Name, ":") {
			return
		}
		r.Headers[f.Name] = f.Value
		r.Fields = append(r.Fields, pkg.Header{Name: f.Name, Value: f.Value})
	})

	if _, err := c.Write([]byte(h2Preface)); err != nil {
		c.Close()
		return nil, err
	}
	// Disable server push with SETTINGS_ENABLE_PUSH=0.
	settings := []byte{0x00, 0x02, 0x00, 0x00, 0x00, 0x00}
	if err := h.writeFrame(frameSettings, 0, 0, settings); err != nil {
		c.Close()
		return nil, err
	}
	return h, nil
}

// dialH2TLS dials TCP, completes a TLS handshake with the given ALPN list, and returns the conn.
func dialH2TLS(t *pkg.Target, d *net.Dialer, addr string, timeout time.Duration, insecure bool, protos []string) (net.Conn, error) {
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: insecure,
		ServerName:         t.Host,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         protos,
	})
	_ = raw.SetDeadline(time.Now().Add(timeout))
	if err := tc.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return tc, nil
}

// Close shuts the connection down.
func (h *H2Conn) Close() error {
	return h.conn.Close()
}

func (h *H2Conn) stream(id uint32) *H2Response {
	r, ok := h.streams[id]
	if !ok {
		r = &H2Response{Stream: id, Headers: make(map[string]string)}
		h.streams[id] = r
	}
	return r
}

func (h *H2Conn) writeFrame(typ, flags byte, stream uint32, payload []byte) error {
	n := len(payload)
	hdr := make([]byte, 9)
	hdr[0] = byte(n >> 16)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n)
	hdr[3] = typ
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:], stream&0x7fffffff)
	if _, err := h.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := h.conn.Write(payload)
		return err
	}
	return nil
}

// SendRequest writes one request on a fresh odd stream, then ends it with DATA.
func (h *H2Conn) SendRequest(method, path string, headers []pkg.Header, body []byte) (uint32, error) {
	if h.next == 0 {
		h.next = 1
	} else {
		h.next += 2
	}
	id := h.next

	fields := []pkg.Header{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: h.scheme},
		{Name: ":authority", Value: h.authority},
		{Name: ":path", Value: path},
	}
	fields = append(fields, headers...)
	block := EncodeH2Headers(fields)

	const maxFrame = 16384
	first := true
	for len(block) > 0 {
		n := len(block)
		if n > maxFrame {
			n = maxFrame
		}
		chunk := block[:n]
		block = block[n:]
		flags := byte(0)
		typ := byte(frameHeaders)
		if !first {
			typ = frameContinuation
		}
		if len(block) == 0 {
			flags |= flagEndHeaders
		}
		if err := h.writeFrame(typ, flags, id, chunk); err != nil {
			return id, err
		}
		first = false
	}

	if len(body) == 0 {
		return id, h.writeFrame(frameData, flagEndStream, id, nil)
	}
	for len(body) > maxFrame {
		if err := h.writeFrame(frameData, 0, id, body[:maxFrame]); err != nil {
			return id, err
		}
		body = body[maxFrame:]
	}
	return id, h.writeFrame(frameData, flagEndStream, id, body)
}

// ReadStreams reads frames until the wanted streams finish or the idle window closes.
func (h *H2Conn) ReadStreams(want []uint32) map[uint32]*H2Response {
	remaining := make(map[uint32]bool, len(want))
	for _, id := range want {
		remaining[id] = true
		delete(h.streams, id)
	}
	idle := 400 * time.Millisecond
	if idle > h.timeout {
		idle = h.timeout
	}
	h.conn.SetReadDeadline(time.Now().Add(h.timeout))

	for {
		if len(remaining) == 0 {
			h.conn.SetReadDeadline(time.Now().Add(idle))
		}
		hdr := make([]byte, 9)
		if _, err := io.ReadFull(h.conn, hdr); err != nil {
			break
		}
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ, flags := hdr[3], hdr[4]
		sid := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(h.conn, payload); err != nil {
				break
			}
		}
		if len(remaining) == 0 {
			h.conn.SetReadDeadline(time.Now().Add(idle))
		}

		switch typ {
		case frameData:
			r := h.stream(sid)
			r.Body = append(r.Body, payload...)
			if len(payload) > 0 {
				h.windowUpdate(sid, len(payload))
			}
			if flags&flagEndStream != 0 {
				r.Done = true
				delete(remaining, sid)
			}
		case frameHeaders:
			frag := stripHeaderPayload(flags, payload)
			h.frag[sid] = append(h.frag[sid], frag...)
			if flags&flagEndHeaders != 0 {
				h.decodeHeaders(sid)
			}
			if flags&flagEndStream != 0 {
				h.stream(sid).Done = true
				delete(remaining, sid)
			}
		case frameContinuation:
			h.frag[sid] = append(h.frag[sid], payload...)
			if flags&flagEndHeaders != 0 {
				h.decodeHeaders(sid)
			}
		case frameRSTStream:
			r := h.stream(sid)
			r.Reset = true
			r.Done = true
			delete(remaining, sid)
		case frameSettings:
			if flags&flagAck == 0 {
				_ = h.writeFrame(frameSettings, flagAck, 0, nil)
			}
		case framePing:
			if flags&flagAck == 0 {
				_ = h.writeFrame(framePing, flagAck, 0, payload)
			}
		case frameGoAway:
			return h.streams
		}
	}
	return h.streams
}

func (h *H2Conn) decodeHeaders(sid uint32) {
	block := h.frag[sid]
	delete(h.frag, sid)
	h.curStream = sid
	_, _ = h.decoder.Write(block)
	_ = h.decoder.Close()
}

func (h *H2Conn) windowUpdate(sid uint32, n int) {
	if n <= 0 || n > 0x7fffffff {
		return
	}
	p := make([]byte, 4)
	binary.BigEndian.PutUint32(p, uint32(n))
	_ = h.writeFrame(frameWindowUpdate, 0, 0, p)
	_ = h.writeFrame(frameWindowUpdate, 0, sid, p)
}

func stripHeaderPayload(flags byte, p []byte) []byte {
	if flags&flagPadded != 0 && len(p) > 0 {
		pad := int(p[0])
		p = p[1:]
		if pad > 0 && pad <= len(p) {
			p = p[:len(p)-pad]
		}
	}
	if flags&flagPriority != 0 && len(p) >= 5 {
		p = p[5:]
	}
	return p
}

// EncodeH2Headers encodes literal header fields without indexing, without validation.
func EncodeH2Headers(fields []pkg.Header) []byte {
	var b []byte
	for _, f := range fields {
		b = append(b, 0x00)
		b = appendHpackString(b, f.Name)
		b = appendHpackString(b, f.Value)
	}
	return b
}

func appendHpackString(b []byte, s string) []byte {
	b = appendHpackInt(b, 0, 7, len(s))
	return append(b, s...)
}

func appendHpackInt(b []byte, prefix byte, bits uint8, v int) []byte {
	max := 1<<bits - 1
	if v < max {
		return append(b, prefix|byte(v))
	}
	b = append(b, prefix|byte(max))
	v -= max
	for v >= 128 {
		b = append(b, byte(v%128+128))
		v /= 128
	}
	return append(b, byte(v))
}
