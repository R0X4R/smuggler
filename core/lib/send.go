package lib

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/R0X4R/smuggler/pkg"
)

// SendRaw replays one raw request file and prints the response untouched.
func SendRaw(opts *pkg.Options) error {
	data, err := os.ReadFile(opts.RequestFile)
	if err != nil {
		return fmt.Errorf("read request file: %w", err)
	}
	raw := normalizeNewlines(data)
	if len(raw) == 0 {
		return fmt.Errorf("request file is empty")
	}

	target, err := ParseTarget(opts.URL)
	if err != nil {
		return err
	}
	timeout := timeoutSeconds(opts.Timeout)
	c, err := Dial(target, timeout, opts.Insecure)
	if err != nil {
		return err
	}
	defer c.Close()

	resp, elapsed, err := c.ExchangeAll(raw, timeout)
	if err != nil {
		return err
	}
	if len(resp) == 0 {
		pkg.PrintWarning("no response after %.2fs", elapsed.Seconds())
		return nil
	}
	os.Stdout.Write(resp)
	if !strings.HasSuffix(string(resp), "\n") {
		fmt.Println()
	}
	return nil
}

func timeoutSeconds(n int) time.Duration {
	return time.Duration(n) * time.Second
}

// normalizeNewlines converts a paste that arrived with bare LF into CRLF.
func normalizeNewlines(data []byte) []byte {
	if strings.Contains(string(data), "\r\n") {
		return data
	}
	return []byte(strings.ReplaceAll(string(data), "\n", "\r\n"))
}
