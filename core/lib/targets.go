package lib

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/R0X4R/smuggler/pkg"
)

// ReadTargets merges targets from flags, positional args, a list file, or stdin.
func ReadTargets(opts *pkg.Options) ([]string, error) {
	var all []string
	if opts.URL != "" {
		all = append(all, opts.URL)
	}
	all = append(all, opts.Targets...)

	lines, err := readTargetLines(opts.List)
	if err != nil {
		return nil, err
	}
	all = append(all, lines...)
	return dedupeTargets(all), nil
}

func readTargetLines(path string) ([]string, error) {
	if path == "-" {
		return scanTargets(os.Stdin)
	}
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open targets file: %w", err)
	}
	defer file.Close()
	return scanTargets(file)
}

func scanTargets(r io.Reader) ([]string, error) {
	var lines []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading input error: %w", err)
	}
	return lines, nil
}

func dedupeTargets(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}
