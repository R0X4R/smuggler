package payloads

import (
	"fmt"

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
	out := fmt.Sprintf("GET %s HTTP/1.1\r\n%s\r\nUser-Agent: %s\r\n", t.Path, line, pkg.RandomUserAgent())
	for _, h := range headers {
		out += h + "\r\n"
	}
	return []byte(out + "Connection: keep-alive\r\n\r\n")
}
