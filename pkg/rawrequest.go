package pkg

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// hiddenHeaders are dropped from a raw request because every probe sets its own framing.
var hiddenHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
	"proxy-connection":  true,
	"upgrade":           true,
	"expect":            true,
}

// ReadRawRequest loads a raw HTTP request and returns its URL plus reusable headers.
func ReadRawRequest(path string) (string, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("read request file: %w", err)
	}
	return ParseRawRequest(data)
}

// ParseRawRequest turns a Burp style request into a target URL and header list.
func ParseRawRequest(data []byte) (string, []string, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimLeft(text, "\n")
	head, _, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return "", nil, fmt.Errorf("request file is empty")
	}

	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return "", nil, fmt.Errorf("bad request line %q", lines[0])
	}
	target := parts[1]

	host := ""
	var headers []string
	for _, line := range lines[1:] {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		lower := strings.ToLower(name)
		if lower == "host" {
			host = strings.TrimSpace(value)
		}
		if hiddenHeaders[lower] {
			continue
		}
		headers = append(headers, name+": "+strings.TrimSpace(value))
	}

	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" {
			return "", nil, fmt.Errorf("bad absolute request target %q", target)
		}
		return u.String(), headers, nil
	}
	if host == "" {
		return "", nil, fmt.Errorf("request has no Host header")
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}

	scheme := "http"
	if _, port, err := net.SplitHostPort(host); err == nil && port == "443" {
		scheme = "https"
	}
	return scheme + "://" + host + target, headers, nil
}

// RawMessage is a parsed raw request with method, target, headers, and body.
type RawMessage struct {
	Method  string
	Target  string
	Host    string
	Headers []Header
	Body    []byte
}

// ParseRawMessage parses a raw request without dropping framing headers or the body.
func ParseRawMessage(data []byte) (*RawMessage, error) {
	text := string(data)
	head, body := text, []byte(nil)
	iCRLF, iLF := strings.Index(text, "\r\n\r\n"), strings.Index(text, "\n\n")
	switch {
	case iCRLF >= 0 && (iLF < 0 || iCRLF <= iLF):
		head, body = text[:iCRLF], []byte(text[iCRLF+4:])
	case iLF >= 0:
		head, body = text[:iLF], []byte(text[iLF+2:])
	}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.TrimLeft(head, "\n")
	lines := strings.Split(head, "\n")

	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return nil, fmt.Errorf("bad request line %q", lines[0])
	}
	msg := &RawMessage{Method: strings.ToUpper(parts[0]), Target: parts[1], Body: body}
	for _, line := range lines[1:] {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "host") {
			msg.Host = strings.TrimSpace(value)
			continue
		}
		msg.Headers = append(msg.Headers, Header{Name: name, Value: strings.TrimSpace(value)})
	}
	return msg, nil
}

// MergeHeaders keeps the base request headers and lets explicit flags win.
func MergeHeaders(base, overrides []string) []string {
	seen := make(map[string]bool, len(overrides))
	for _, h := range overrides {
		if name, _, ok := strings.Cut(h, ":"); ok {
			seen[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, h := range base {
		if name, _, ok := strings.Cut(h, ":"); ok && seen[strings.ToLower(strings.TrimSpace(name))] {
			continue
		}
		out = append(out, h)
	}
	return append(out, overrides...)
}
