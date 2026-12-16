package lib

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/R0X4R/smuggler/pkg"
)

// ParseTarget accepts a bare host, host/path, or full URL.
func ParseTarget(raw string) (*pkg.Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", raw, err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("missing host in %q", raw)
	}

	t := &pkg.Target{Raw: raw, Scheme: strings.ToLower(u.Scheme), Path: u.RequestURI()}
	if t.Path == "" {
		t.Path = "/"
	}

	port := u.Port()
	if port == "" {
		switch t.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
	}

	t.Host, t.Port, t.TLS = u.Hostname(), port, t.Scheme == "https"
	t.HostHeader = t.Host
	if !((t.Scheme == "http" && port == "80") || (t.Scheme == "https" && port == "443")) {
		t.HostHeader = net.JoinHostPort(t.Host, port)
	}
	return t, nil
}

// Conn is a raw connection used to emit hand-built requests.
type Conn struct {
	net.Conn
}

// Dial opens a TCP or TLS connection to the target.
func Dial(t *pkg.Target, timeout time.Duration, insecure bool) (*Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(t.Host, t.Port)
	var (
		c   net.Conn
		err error
	)
	if t.TLS {
		c, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			InsecureSkipVerify: insecure,
			ServerName:         t.Host,
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		c, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	return &Conn{Conn: c}, nil
}

// Exchange writes raw and reads one complete response.
func (c *Conn) Exchange(raw []byte, timeout time.Duration) (resp []byte, elapsed time.Duration, timedOut bool, err error) {
	start := time.Now()
	if _, err = c.Write(raw); err != nil {
		return nil, 0, false, err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, rerr := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if ResponseComplete(buf) {
				break
			}
		}
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				timedOut = true
			}
			break
		}
	}
	return buf, time.Since(start), timedOut, nil
}

// ExchangeAll writes raw and drains every response with a short idle window.
func (c *Conn) ExchangeAll(raw []byte, timeout time.Duration) ([]byte, time.Duration, error) {
	start := time.Now()
	if _, err := c.Write(raw); err != nil {
		return nil, 0, err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	var buf []byte
	tmp := make([]byte, 4096)
	got := false
	for {
		n, rerr := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if !got {
				got = true
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			}
		}
		if rerr != nil {
			break
		}
	}
	return buf, time.Since(start), nil
}

// ExchangePaused sends the head, waits, then sends the body and drains responses.
func (c *Conn) ExchangePaused(head, body []byte, pause, timeout time.Duration) ([]byte, time.Duration, bool, error) {
	start := time.Now()
	if _, err := c.Write(head); err != nil {
		return nil, 0, false, err
	}
	time.Sleep(pause)
	if _, err := c.Write(body); err != nil {
		return nil, 0, false, err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	var buf []byte
	tmp := make([]byte, 4096)
	got := false
	for {
		n, rerr := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if !got {
				got = true
				c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			}
		}
		if rerr != nil {
			if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
				return buf, time.Since(start), len(buf) == 0, nil
			}
			break
		}
	}
	return buf, time.Since(start), false, nil
}

// StatusCodes walks the response stream and returns real final status codes.
func StatusCodes(b []byte) []int {
	var out []int
	for len(b) >= 12 {
		b = bytes.TrimLeft(b, "\r\n")
		if !bytes.HasPrefix(b, []byte("HTTP/1.")) {
			break
		}
		lineEnd := bytes.Index(b, []byte("\r\n"))
		if lineEnd < 0 {
			break
		}
		code, ok := parseStatusLine(b[:lineEnd])
		if !ok {
			break
		}
		headEnd := bytes.Index(b, []byte("\r\n\r\n"))
		if headEnd < 0 {
			break
		}
		head, rest := b[:headEnd], b[headEnd+4:]
		advance, complete := responseBodyLen(head, rest, code)
		if code >= 200 {
			out = append(out, code)
		}
		if !complete || advance >= len(rest) {
			break
		}
		b = rest[advance:]
	}
	return out
}

func parseStatusLine(line []byte) (int, bool) {
	if len(line) < 12 || string(line[:7]) != "HTTP/1." || (line[7] != '0' && line[7] != '1') || line[8] != ' ' {
		return 0, false
	}
	if len(line) > 12 && line[12] != ' ' {
		return 0, false
	}
	n, err := strconv.Atoi(string(line[9:12]))
	if err != nil || n < 100 || n > 599 {
		return 0, false
	}
	return n, true
}

// responseBodyLen returns how many body bytes belong to this response.
func responseBodyLen(head, body []byte, code int) (int, bool) {
	if code < 200 || code == 204 || code == 304 {
		return 0, true
	}
	cl, chunked := -1, false
	lines := strings.Split(string(head), "\r\n")
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "content-length":
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n >= 0 {
				cl = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(value), "chunked") {
				chunked = true
			}
		}
	}
	if chunked {
		return chunkedConsumed(body)
	}
	if cl >= 0 {
		if cl > len(body) {
			return 0, false
		}
		return cl, true
	}
	// A response without framing runs to connection close, so no later status is real.
	return len(body), true
}

// chunkedConsumed returns the byte count of one chunked body, including trailers.
func chunkedConsumed(b []byte) (int, bool) {
	i := 0
	for {
		j := bytes.Index(b[i:], []byte("\r\n"))
		if j < 0 {
			return 0, false
		}
		line := string(b[i : i+j])
		if k := strings.IndexByte(line, ';'); k >= 0 {
			line = line[:k]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || size < 0 {
			return 0, false
		}
		i += j + 2
		if size == 0 {
			for {
				k := bytes.Index(b[i:], []byte("\r\n"))
				if k < 0 {
					return 0, false
				}
				if k == 0 {
					return i + 2, true
				}
				i += k + 2
			}
		}
		if i+int(size)+2 > len(b) {
			return 0, false
		}
		i += int(size) + 2
	}
}

// FirstStatus returns the first status code, or 0.
func FirstStatus(b []byte) int {
	if codes := StatusCodes(b); len(codes) > 0 {
		return codes[0]
	}
	return 0
}

// ResponseComplete reports whether b holds one fully delivered response.
func ResponseComplete(b []byte) bool {
	idx := bytes.Index(b, []byte("\r\n\r\n"))
	if idx < 0 {
		return false
	}
	lines := strings.Split(string(b[:idx]), "\r\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "HTTP/1.") {
		return false
	}
	body := b[idx+4:]
	cl, chunked := -1, false
	for _, line := range lines[1:] {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "content-length":
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				cl = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(value), "chunked") {
				chunked = true
			}
		}
	}
	if chunked {
		return chunkedComplete(body)
	}
	if cl >= 0 {
		return len(body) >= cl
	}
	return false
}

func chunkedComplete(b []byte) bool {
	i := 0
	for {
		j := bytes.Index(b[i:], []byte("\r\n"))
		if j < 0 {
			return false
		}
		line := strings.TrimSpace(string(b[i : i+j]))
		if k := strings.IndexByte(line, ';'); k >= 0 {
			line = line[:k]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil {
			return false
		}
		i += j + 2
		if size == 0 {
			return true
		}
		if i+int(size)+2 > len(b) {
			return false
		}
		i += int(size) + 2
	}
}
