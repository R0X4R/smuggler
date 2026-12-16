package lib

import (
	"fmt"

	"github.com/R0X4R/smuggler/core/payloads"
	"github.com/R0X4R/smuggler/pkg"
)

// runH2 runs the HTTP/2 downgrade and CRLF probes that were requested.
func (d *Detector) runH2(want map[string]bool) []pkg.Result {
	if !want["H2.CL"] && !want["H2.TE"] && !want["H2.CRLF"] {
		return nil
	}

	base, missing, missingStatus, err := d.h2Baseline()
	if err != nil {
		var out []pkg.Result
		for _, name := range []string{"H2.CL", "H2.TE", "H2.CRLF"} {
			if want[name] {
				out = append(out, pkg.Result{Target: d.Target.Raw, Technique: name, Verdict: pkg.Inconclusive, Detail: "HTTP/2 unavailable: " + err.Error()})
			}
		}
		return out
	}

	var out []pkg.Result
	if want["H2.CL"] {
		out = append(out, d.h2Smuggle("H2.CL", "downgrade", payloads.H2CL(d.Target, d.Headers, missing), base, missing, missingStatus))
	}
	if want["H2.TE"] {
		out = append(out, d.h2Smuggle("H2.TE", "downgrade", payloads.H2TE(d.Target, d.Headers, missing), base, missing, missingStatus))
	}
	if want["H2.CRLF"] {
		hit := false
		for _, v := range payloads.H2CRLFVariants(d.Target, d.Headers, missing) {
			r := d.h2Smuggle("H2.CRLF", v.Name, v.Probe, base, missing, missingStatus)
			if r.Verdict == pkg.Vulnerable {
				hit = true
			}
			out = append(out, r)
			if hit {
				break
			}
		}
	}
	return out
}

func (d *Detector) h2Status(path string) (int, error) {
	c, err := DialH2(d.Target, d.Timeout, d.Insecure)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	id, err := c.SendRequest("GET", path, nil, nil)
	if err != nil {
		return 0, err
	}
	res := c.ReadStreams([]uint32{id})
	r := res[id]
	if r == nil {
		return 0, fmt.Errorf("no response on stream %d", id)
	}
	return r.Status, nil
}

func (d *Detector) h2Baseline() (base int, missing string, missingStatus int, err error) {
	base, err = d.h2Status(d.Target.Path)
	if err != nil {
		return 0, "", 0, err
	}
	missing = randomPath()
	missingStatus, err = d.h2Status(missing)
	if err != nil {
		return 0, "", 0, err
	}
	return base, missing, missingStatus, nil
}

func (d *Detector) h2Smuggle(technique, variant string, p payloads.H2Probe, base int, missing string, missingStatus int) pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: technique, Variant: variant}
	c, err := DialH2(d.Target, d.Timeout, d.Insecure)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	defer c.Close()

	id1, err := c.SendRequest(p.Method, p.Path, p.Headers, p.Body)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	id2, err := c.SendRequest("GET", d.Target.Path, nil, nil)
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	res := c.ReadStreams([]uint32{id1, id2})
	r1, r2 := res[id1], res[id2]

	switch {
	case r2 == nil || (r2.Status == 0 && !r2.Reset):
		r.Verdict, r.Detail = pkg.Inconclusive, "the follow-up stream never answered"
	case missingStatus != 0 && missingStatus != base && r2.Status == missingStatus:
		r.Verdict = pkg.Vulnerable
		r.Detail = fmt.Sprintf("the follow-up stream answered %d, which is what the smuggled request for %s gets", r2.Status, missing)
	case r2.Status != 0 && r2.Status != base:
		r.Verdict = pkg.Suspicious
		r.Detail = fmt.Sprintf("the follow-up stream answered %d while a normal request answers %d", r2.Status, base)
	default:
		first := 0
		if r1 != nil {
			first = r1.Status
		}
		r.Verdict = pkg.NotVulnerable
		r.Detail = fmt.Sprintf("streams answered %d and %d, no desync", first, r2.Status)
	}
	return r
}
