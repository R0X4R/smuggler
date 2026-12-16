package payloads

import (
	"fmt"

	"github.com/R0X4R/smuggler/pkg"
)

// PlainPost builds a non-ambiguous POST with an empty body.
func PlainPost(t *pkg.Target, headers []string) []byte {
	return []byte(head(t, headers, "Content-Length: 0\r\n"))
}

// ChunkControl builds a complete chunked body both parsers should accept.
func ChunkControl(t *pkg.Target, headers []string) []byte {
	body := "0\r\n\r\n"
	framing := fmt.Sprintf("Content-Length: %d\r\nTransfer-Encoding: chunked\r\n", len(body))
	return []byte(head(t, headers, framing) + body)
}
