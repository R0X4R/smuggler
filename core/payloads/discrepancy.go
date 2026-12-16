package payloads

import (
	"fmt"
	"strings"

	"github.com/R0X4R/smuggler/pkg"
)

// Mask is one spelling of the Host header used to compare how each hop parses it.
type Mask struct {
	Name string
	Line string
}

// Masks returns a normal Host, two masked Hosts, and a fake header control.
func Masks(host string) []Mask {
	return []Mask{
		{Name: "normal", Line: "Host: " + host},
		{Name: "leading-space", Line: " Host: " + host},
		{Name: "space-colon", Line: "Host : " + host},
		{Name: "control", Line: "Xost: " + host},
	}
}

// MaskedGet builds a GET whose Host line is replaced by one mask.
func MaskedGet(t *pkg.Target, line string, headers []string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n%s\r\n", t.Path, line)
	if !hasHeader(headers, "User-Agent") {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", pkg.RandomUserAgent())
	}
	for _, h := range headers {
		b.WriteString(h)
		b.WriteString("\r\n")
	}
	b.WriteString("Connection: keep-alive\r\n\r\n")
	return []byte(b.String())
}
