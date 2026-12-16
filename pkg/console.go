package pkg

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/fatih/color"
)

var (
	outMu      sync.Mutex
	outWriter  io.Writer = os.Stdout
	outFile    *os.File
	silent     bool
	jsonOutput bool
)

// SetSilent configures whether non-essential status messages are hidden.
func SetSilent(s bool) {
	outMu.Lock()
	defer outMu.Unlock()
	silent = s
}

// SetNoColor disables ANSI color codes in console output.
func SetNoColor(disabled bool) {
	color.NoColor = disabled
}

// SetJSONOutput enables json formatted result lines.
func SetJSONOutput(enabled bool) {
	outMu.Lock()
	defer outMu.Unlock()
	jsonOutput = enabled
}

// SetOutputFile opens a file path for recording results.
func SetOutputFile(path string) error {
	if path == "" {
		return nil
	}
	outMu.Lock()
	defer outMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	outFile = f
	return nil
}

// CloseOutput safely flushes and closes any open result file.
func CloseOutput() {
	outMu.Lock()
	defer outMu.Unlock()
	if outFile != nil {
		_ = outFile.Close()
		outFile = nil
	}
}

// PrintInfo prints an informational status message.
func PrintInfo(format string, args ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	if silent || jsonOutput {
		return
	}
	symbol := fmt.Sprintf("[%s]", color.BlueString("INF"))
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(outWriter, "%s %s\n", symbol, msg)
}

// PrintSuccess prints a completed scan or successful finding.
func PrintSuccess(format string, args ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	if silent || jsonOutput {
		return
	}
	symbol := fmt.Sprintf("[%s]", color.GreenString("SUC"))
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(outWriter, "%s %s\n", symbol, msg)
}

// PrintWarning prints a cautionary notice.
func PrintWarning(format string, args ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	if silent || jsonOutput {
		return
	}
	symbol := fmt.Sprintf("[%s]", color.YellowString("WRN"))
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(outWriter, "%s %s\n", symbol, msg)
}

// PrintError prints a failure or error message.
func PrintError(format string, args ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	symbol := fmt.Sprintf("[%s]", color.RedString("ERR"))
	msg := fmt.Sprintf(format, args...)
	writer := outWriter
	// Keep JSON lines clean by sending errors to stderr when JSON output is on.
	if jsonOutput {
		writer = os.Stderr
	}
	fmt.Fprintf(writer, "%s %s\n", symbol, msg)
}

// LogFinding records one detection result to console and optional output file.
func LogFinding(r Result) {
	outMu.Lock()
	defer outMu.Unlock()

	if !jsonOutput && r.Verdict == NotVulnerable {
		return
	}
	if silent && r.Verdict != Vulnerable && r.Verdict != Suspicious {
		return
	}

	if jsonOutput {
		data, err := json.Marshal(r)
		if err == nil {
			fmt.Fprintln(outWriter, string(data))
			if outFile != nil {
				_, _ = outFile.Write(append(data, '\n'))
			}
		}
		return
	}

	label, paint := "SKP", color.HiBlackString
	switch r.Verdict {
	case Vulnerable:
		label, paint = "VUL", color.RedString
	case Suspicious:
		label, paint = "SUS", color.YellowString
	case Inconclusive:
		label, paint = "INC", color.HiBlackString
	}

	tech := r.Technique
	if r.Variant != "" {
		tech = tech + "/" + r.Variant
	}
	line := fmt.Sprintf("[%s] %s %s %s", paint(label), r.Target, tech, r.Detail)
	fmt.Fprintln(outWriter, line)
	if outFile != nil {
		plain := fmt.Sprintf("[%s] %s %s %s", label, r.Target, tech, r.Detail)
		_, _ = outFile.WriteString(plain + "\n")
	}
}
