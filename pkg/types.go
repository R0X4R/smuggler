package pkg

// Target is one endpoint reachable over raw TCP.
type Target struct {
	Raw        string
	Scheme     string
	Host       string
	Port       string
	TLS        bool
	HostHeader string
	Path       string
}

// Header is one named header line used by the HTTP/2 writer.
type Header struct {
	Name  string
	Value string
}

// Verdict is the outcome of one detection check.
type Verdict string

const (
	Vulnerable    Verdict = "VULNERABLE"
	Suspicious    Verdict = "SUSPICIOUS"
	NotVulnerable Verdict = "not-vulnerable"
	Inconclusive  Verdict = "inconclusive"
	Skipped       Verdict = "skipped"
)

// Result holds one detection check for one target.
type Result struct {
	Target    string  `json:"target"`
	Technique string  `json:"technique"`
	Variant   string  `json:"variant,omitempty"`
	Verdict   Verdict `json:"verdict"`
	Detail    string  `json:"detail"`
	ElapsedMS int64   `json:"elapsed_ms"`
}
