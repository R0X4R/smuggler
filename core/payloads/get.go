package payloads

import (
	"fmt"
	"strings"

	"github.com/R0X4R/smuggler/pkg"
)

// Get builds a plain keep-alive GET for baselines and follow-ups.
func Get(t *pkg.Target, path string, headers []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, t.HostHeader)
	if !hasHeader(headers, "User-Agent") {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", pkg.RandomUserAgent())
	}
	for _, h := range headers {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString("Accept: */*\r\nConnection: keep-alive\r\n\r\n")
	return []byte(b.String())
}
