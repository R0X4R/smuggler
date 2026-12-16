package lib

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/R0X4R/smuggler/core/payloads"
	"github.com/R0X4R/smuggler/pkg"
)

// Baseline holds the normal responses used to judge probes.
type Baseline struct {
	Status        int
	Latency       time.Duration
	Missing       string
	MissingStatus int
}

// Detector runs smuggling probes against one target.
type Detector struct {
	Target     *pkg.Target
	Timeout    time.Duration
	Pause      time.Duration
	Insecure   bool
	Headers    []string
	LeakPath   string
	LeakParam  string
	LeakLength int
}

// NewDetector returns a detector for one target.
func NewDetector(t *pkg.Target, timeout, pause time.Duration, insecure bool, headers []string) *Detector {
	return &Detector{Target: t, Timeout: timeout, Pause: pause, Insecure: insecure, Headers: headers, LeakPath: "/", LeakParam: "search"}
}

func (d *Detector) exchange(raw []byte) ([]byte, time.Duration, bool, error) {
	c, err := Dial(d.Target, d.Timeout, d.Insecure)
	if err != nil {
		return nil, 0, false, err
	}
	defer c.Close()
	return c.Exchange(raw, d.Timeout)
}

func (d *Detector) exchangeAll(raw []byte) ([]byte, time.Duration, error) {
	c, err := Dial(d.Target, d.Timeout, d.Insecure)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	return c.ExchangeAll(raw, d.Timeout)
}

// Baseline records the normal status and the status of a random missing path.
func (d *Detector) Baseline() (*Baseline, error) {
	b := &Baseline{Missing: randomPath()}
	resp, elapsed, _, err := d.exchange(payloads.Get(d.Target, d.Target.Path, d.Headers))
	if err != nil {
		return nil, err
	}
	b.Status, b.Latency = FirstStatus(resp), elapsed

	resp, _, _, err = d.exchange(payloads.Get(d.Target, b.Missing, d.Headers))
	if err == nil {
		b.MissingStatus = FirstStatus(resp)
	}
	return b, nil
}

// Control sends a clean POST plus a follow-up on one connection.
func (d *Detector) Control() ([]int, error) {
	raw := append(payloads.PlainPost(d.Target, d.Headers), payloads.Get(d.Target, d.Target.Path, d.Headers)...)
	resp, _, err := d.exchangeAll(raw)
	if err != nil {
		return nil, err
	}
	return StatusCodes(resp), nil
}

// timingControl sends a valid chunked body and reports whether it answered.
func (d *Detector) timingControl() (time.Duration, bool) {
	resp, elapsed, timedOut, err := d.exchange(payloads.ChunkControl(d.Target, d.Headers))
	if err != nil || timedOut {
		return elapsed, false
	}
	return elapsed, len(StatusCodes(resp)) > 0
}

// Run executes the requested techniques and returns one result per probe.
func (d *Detector) Run(techniques []string, level string) ([]pkg.Result, error) {
	base, err := d.Baseline()
	if err != nil {
		return nil, err
	}
	pkg.PrintInfo("%s responds %d in %dms", d.Target.Raw, base.Status, base.Latency.Milliseconds())

	ctrl, err := d.Control()
	if err != nil {
		ctrl = nil
	}
	ctrlElapsed, ctrlOK := d.timingControl()

	want := make(map[string]bool, len(techniques))
	for _, t := range techniques {
		want[t] = true
	}

	muts := payloads.Mutations(payloads.Level(level))
	var out []pkg.Result
	hits := make(map[string]bool)

	for _, m := range muts {
		if hits["CL.TE"] {
			break
		}
		if m.Plain {
			if want["CL.TE"] {
				r := d.timing(payloads.CLTEWith(d.Target, d.Headers, m.Header), ctrlElapsed, ctrlOK, "CL.TE")
				r.Variant = "timing"
				if r.Verdict == pkg.Vulnerable {
					r = d.confirmCLTE(r, base, m.Header)
					if r.Verdict == pkg.Vulnerable {
						hits["CL.TE"] = true
					}
				}
				out = append(out, r)
			}
			if want["TE.CL"] && !hits["TE.CL"] && !hits["CL.TE"] {
				r := d.tecl(m.Header, "TE.CL", "differential", base, ctrl)
				if r.Verdict == pkg.Vulnerable {
					hits["TE.CL"] = true
				}
				out = append(out, r)
			}
			continue
		}

		if !want["TE.TE"] || hits["TE.TE"] {
			continue
		}
		r := d.timing(payloads.CLTEWith(d.Target, d.Headers, m.Header), ctrlElapsed, ctrlOK, "TE.TE")
		r.Variant = m.Name
		if r.Verdict == pkg.Vulnerable {
			r = d.confirmCLTE(r, base, m.Header)
			if r.Verdict == pkg.Vulnerable {
				hits["TE.TE"] = true
			}
			out = append(out, r)
		}
	}

	if want["CL.0"] && !hits["CL.0"] {
		r := d.cl0(base, ctrl)
		if r.Verdict == pkg.Vulnerable {
			hits["CL.0"] = true
		}
		out = append(out, r)
	}

	if want["PAUSE"] && !hits["PAUSE"] {
		r := d.pauseProbe(base)
		if r.Verdict == pkg.Vulnerable {
			hits["PAUSE"] = true
		}
		out = append(out, r)
	}

	if want["DISCREPANCY"] && !hits["DISCREPANCY"] {
		r := d.discrepancy()
		if r.Verdict == pkg.Vulnerable || r.Verdict == pkg.Suspicious {
			hits["DISCREPANCY"] = true
		}
		out = append(out, r)
	}

	out = append(out, d.runH2(want)...)

	// A stack cannot be CL.TE and TE.CL at once, so skip the rest once CL.TE lands.
	if hits["CL.TE"] {
		for _, t := range []string{"TE.CL", "TE.TE"} {
			if want[t] && !hits[t] {
				hits[t] = true
				out = append(out, d.skipped(t, "CL.TE already confirms this stack"))
			}
		}
	}

	// Keep one quiet summary per technique that never produced a result.
	seen := make(map[string]bool, len(out))
	for _, r := range out {
		seen[r.Technique] = true
	}
	for _, t := range techniques {
		if seen[t] {
			continue
		}
		switch t {
		case "CL.TE":
			out = append(out, d.quiet("CL.TE", "timing probe answered normally"))
		case "TE.CL":
			out = append(out, d.quiet("TE.CL", "probe and control agreed"))
		case "TE.TE":
			out = append(out, d.quiet("TE.TE", fmt.Sprintf("%d obfuscated headers, none stalled", len(muts))))
		case "CL.0":
			out = append(out, d.quiet("CL.0", "body was not parsed as a request"))
		case "PAUSE":
			out = append(out, d.quiet("PAUSE", "the resumed body was not parsed as a request"))
		case "DISCREPANCY":
			out = append(out, d.quiet("DISCREPANCY", "no masked header changed the response"))
		}
	}
	return out, nil
}

// skipped marks a probe that cannot add information for this target.
func (d *Detector) skipped(technique, why string) pkg.Result {
	return pkg.Result{Target: d.Target.Raw, Technique: technique, Verdict: pkg.Skipped, Detail: why}
}

// quiet records a probe that ran and found nothing.
func (d *Detector) quiet(technique, why string) pkg.Result {
	return pkg.Result{Target: d.Target.Raw, Technique: technique, Verdict: pkg.NotVulnerable, Detail: why}
}

// timing flags a probe that stalls while a valid chunked control answers fast.
func (d *Detector) timing(probe []byte, ctrlElapsed time.Duration, ctrlOK bool, technique string) pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: technique}
	resp, elapsed, timedOut, err := d.exchange(probe)
	codes := StatusCodes(resp)
	r.ElapsedMS = elapsed.Milliseconds()

	switch {
	case err != nil:
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
	case timedOut && len(codes) == 0 && ctrlOK && ctrlElapsed < d.Timeout/2:
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("probe stalled %.2fs; a valid chunked request answered in %.2fs", elapsed.Seconds(), ctrlElapsed.Seconds())
	case timedOut && len(codes) > 0:
		r.Verdict, r.Detail = pkg.Inconclusive, fmt.Sprintf("the server answered %d but the read did not finish before the timeout", codes[0])
	case timedOut:
		r.Verdict, r.Detail = pkg.Inconclusive, "probe and a valid chunked request both stalled, so timing proves nothing"
	case len(codes) == 0:
		r.Verdict, r.Detail = pkg.Suspicious, "connection closed without a response"
	default:
		r.Verdict, r.Detail = pkg.NotVulnerable, fmt.Sprintf("answered %v in %.2fs, so both hops agreed on the body", codes, elapsed.Seconds())
	}
	return r
}

// confirmCLTE re-checks a timing stall by smuggling a request for a missing path.
func (d *Detector) confirmCLTE(r pkg.Result, base *Baseline, te string) pkg.Result {
	if base.MissingStatus == 0 || base.MissingStatus == base.Status {
		return r
	}
	raw := append(payloads.CLTEDiffWith(d.Target, d.Headers, te, base.Missing), payloads.Get(d.Target, d.Target.Path, d.Headers)...)
	resp, _, err := d.exchangeAll(raw)
	if err != nil {
		r.Verdict = pkg.Suspicious
		r.Detail = fmt.Sprintf("the probe stalled %.2fs, but the differential re-check failed: %s", float64(r.ElapsedMS)/1000, err.Error())
		return r
	}
	codes := StatusCodes(resp)
	if len(codes) > 1 && hasAny(codes[1:], base.MissingStatus) {
		r.Detail = fmt.Sprintf("probe stalled %.2fs and the smuggled request answered %d", float64(r.ElapsedMS)/1000, base.MissingStatus)
		return r
	}
	r.Verdict = pkg.Suspicious
	r.Detail = fmt.Sprintf("the probe stalled %.2fs, but the differential re-check got %v instead of a %d for %s", float64(r.ElapsedMS)/1000, codes, base.MissingStatus, base.Missing)
	return r
}

// tecl sends a TE.CL probe plus a follow-up and looks for a desynced status.
func (d *Detector) tecl(te, technique, variant string, base *Baseline, ctrl []int) pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: technique, Variant: variant}
	raw := append(payloads.TECLWith(d.Target, d.Headers, te), payloads.Get(d.Target, d.Target.Path, d.Headers)...)
	resp, elapsed, err := d.exchangeAll(raw)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	codes := StatusCodes(resp)
	r.ElapsedMS = elapsed.Milliseconds()

	switch {
	case len(codes) == 0:
		r.Verdict, r.Detail = pkg.Inconclusive, "no response before the timeout, so this direction stays unconfirmed"
	case len(codes) > 1 && len(unexpected(codes[1:], ctrl)) > 0:
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("the leftover bytes prefixed the follow-up and the back-end answered %v, control %v", unexpected(codes[1:], ctrl), ctrl)
	default:
		r.Verdict, r.Detail = pkg.NotVulnerable, fmt.Sprintf("probe %v, control %v, no desync", codes, ctrl)
	}
	return r
}

// cl0 checks whether the body of a POST is parsed as a new request.
func (d *Detector) cl0(base *Baseline, ctrl []int) pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: "CL.0", Variant: "differential"}
	want := base.MissingStatus
	if want == 0 {
		want = 404
	}

	raw := append(payloads.CL0(d.Target, d.Headers, base.Missing), payloads.Get(d.Target, d.Target.Path, d.Headers)...)
	resp, elapsed, err := d.exchangeAll(raw)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	codes := StatusCodes(resp)
	r.ElapsedMS = elapsed.Milliseconds()

	switch {
	case len(codes) == 0:
		r.Verdict, r.Detail = pkg.Inconclusive, "no response before the timeout"
	case base.Status != want && len(codes) > 1 && hasAny(codes[1:], want):
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("the body was parsed as a request and %s answered %d", base.Missing, want)
	case len(codes) > 1 && len(unexpected(codes[1:], ctrl)) > 0:
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("the body was parsed as a request and answered %v", unexpected(codes[1:], ctrl))
	default:
		r.Verdict, r.Detail = pkg.NotVulnerable, fmt.Sprintf("probe %v, control %v, no desync", codes, ctrl)
	}
	return r
}

// pauseProbe sends headers, waits, then sends a smuggled body and looks for its reply.
func (d *Detector) pauseProbe(base *Baseline) pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: "PAUSE", Variant: fmt.Sprintf("%ds", int(d.Pause.Seconds()))}
	want := base.MissingStatus
	if want == 0 {
		want = 404
	}

	headBlock, body := payloads.PAUSE(d.Target, d.Headers, base.Missing)
	ctrlStatus := base.Status
	immediate := append(append([]byte(nil), headBlock...), body...)
	if resp, _, err := d.exchangeAll(immediate); err == nil {
		if c := FirstStatus(resp); c != 0 {
			ctrlStatus = c
		}
	}

	resp, elapsed, timedOut, err := d.pausedExchange(headBlock, body)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	codes := StatusCodes(resp)
	r.ElapsedMS = elapsed.Milliseconds()

	switch {
	case timedOut && len(codes) == 0:
		r.Verdict, r.Detail = pkg.Inconclusive, "the connection went quiet after the pause, so this needs a manual check"
	case want != 0 && want != ctrlStatus && hasAny(codes, want):
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("after a %ds pause the resumed body was parsed as a new request and %s answered %d", int(d.Pause.Seconds()), base.Missing, want)
	case len(codes) > 1 && hasAny(codes[1:], want):
		r.Verdict, r.Detail = pkg.Vulnerable, fmt.Sprintf("after a %ds pause the resumed body was parsed as a new request and %s answered %d", int(d.Pause.Seconds()), base.Missing, want)
	default:
		r.Verdict, r.Detail = pkg.NotVulnerable, fmt.Sprintf("probe %v, so the server kept the request together across the pause", codes)
	}
	return r
}

func (d *Detector) pausedExchange(head, body []byte) ([]byte, time.Duration, bool, error) {
	c, err := Dial(d.Target, d.Timeout, d.Insecure)
	if err != nil {
		return nil, 0, false, err
	}
	defer c.Close()
	return c.ExchangePaused(head, body, d.Pause, d.Timeout)
}

// discrepancy compares how the chain parses a normal and a masked Host header.
func (d *Detector) discrepancy() pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: "DISCREPANCY", Variant: "masked-host"}
	code := make(map[string]int)
	for _, m := range payloads.Masks(d.Target.HostHeader) {
		resp, _, _, err := d.exchange(payloads.MaskedGet(d.Target, m.Line, d.Headers))
		if err != nil {
			r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
			return r
		}
		code[m.Name] = FirstStatus(resp)
	}

	normal, control := code["normal"], code["control"]
	for _, name := range []string{"leading-space", "space-colon"} {
		// 400 and 431 are syntax rejections from a strict parser, not a hidden header.
		if c := code[name]; c != 0 && c != normal && c != control && c != 400 && c != 431 {
			r.Verdict = pkg.Suspicious
			r.Detail = fmt.Sprintf("a %s Host answered %d, a normal Host answered %d, and a fake header answered %d, so one hop hides the masked header", name, c, normal, control)
			return r
		}
	}

	r.Verdict = pkg.NotVulnerable
	r.Detail = fmt.Sprintf("normal %d, leading space %d, space before colon %d, fake header %d", normal, code["leading-space"], code["space-colon"], control)
	return r
}

func unexpected(codes []int, ctrl []int) []int {
	var out []int
	for _, c := range codes {
		if (c == 400 || c == 404 || c == 501) && !hasAny(ctrl, c) {
			out = append(out, c)
		}
	}
	return out
}

func hasAny(codes []int, want int) bool {
	for _, c := range codes {
		if c == want {
			return true
		}
	}
	return false
}

func randomPath() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "/gosmuggler-" + hex.EncodeToString(b)
}
