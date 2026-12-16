package payloads

import (
	"fmt"
	"strings"

	"github.com/R0X4R/smuggler/pkg"
)

// head renders a POST header block with the supplied framing headers.
func head(t *pkg.Target, headers []string, framing string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: %s\r\n", t.Path, t.HostHeader)
	if !hasHeader(headers, "User-Agent") {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", pkg.RandomUserAgent())
	}
	for _, h := range headers {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString(framing)
	b.WriteString("Connection: keep-alive\r\n\r\n")
	return b.String()
}

// hasHeader reports whether the list already sets the named header.
func hasHeader(headers []string, name string) bool {
	for _, h := range headers {
		key, _, ok := strings.Cut(h, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), name) {
			return true
		}
	}
	return false
}
