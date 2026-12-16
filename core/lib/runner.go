package lib

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/R0X4R/smuggler/pkg"
)

// Execute runs smuggling checks across every input target.
func Execute(ctx context.Context, opts *pkg.Options) error {
	targets, err := ReadTargets(opts)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("no targets to test")
	}

	pkg.PrintInfo("Testing %d target(s) with %s", len(targets), strings.Join(opts.Techniques, ","))
	pkg.PrintInfo("Verdicts: VUL vulnerable, SUS suspicious, INC inconclusive, SKP skipped")
	timeout := time.Duration(opts.Timeout) * time.Second

	var wg sync.WaitGroup
	sem := make(chan struct{}, opts.Threads)
	var mu sync.Mutex
	var findings, failed int

	for _, raw := range targets {
		if ctx.Err() != nil {
			break
		}

		target, err := ParseTarget(raw)
		if err != nil {
			pkg.PrintError("%s: %v", raw, err)
			mu.Lock()
			failed++
			mu.Unlock()
			continue
		}
		if opts.Path != "" {
			target.Path = opts.Path
		}
		if opts.Host != "" {
			target.HostHeader = opts.Host
		}

		wg.Add(1)
		sem <- struct{}{}

		go func(t *pkg.Target) {
			defer wg.Done()
			defer func() { <-sem }()

			detector := NewDetector(t, timeout, time.Duration(opts.Pause)*time.Second, opts.Insecure, opts.Headers)
			detector.LeakPath, detector.LeakParam, detector.LeakLength = opts.LeakPath, opts.LeakParam, opts.LeakLength
			results, err := detector.Run(opts.Techniques, opts.Mutations)
			if err != nil {
				pkg.PrintError("%s: %v", t.Raw, err)
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			for _, r := range results {
				if r.Verdict == pkg.Vulnerable || r.Verdict == pkg.Suspicious {
					mu.Lock()
					findings++
					mu.Unlock()
				}
				pkg.LogFinding(r)
			}
		}(target)
	}

	wg.Wait()

	if failed == len(targets) {
		return fmt.Errorf("all %d target(s) failed", failed)
	}
	if findings > 0 {
		pkg.PrintSuccess("Scan complete: %d confirmed or suspicious probe result(s)", findings)
	} else {
		pkg.PrintWarning("Scan complete: nothing confirmed")
	}
	return nil
}
