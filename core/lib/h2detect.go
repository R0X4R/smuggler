package lib

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/R0X4R/smuggler/core/payloads"
	"github.com/R0X4R/smuggler/pkg"
)

var leakKeyRe = regexp.MustCompile(`(?i)x-frontend-key\s*:\s*([^\s<"']+)`)

// runH2 runs the HTTP/2 downgrade, CRLF, and tunnelling probes that were requested.
func (d *Detector) runH2(want map[string]bool) []pkg.Result {
	var out []pkg.Result

	if want["H2.CL"] || want["H2.TE"] || want["H2.CRLF"] {
		base, missing, missingStatus, err := d.h2Baseline()
		if err != nil {
			for _, name := range []string{"H2.CL", "H2.TE", "H2.CRLF"} {
				if want[name] {
					out = append(out, pkg.Result{Target: d.Target.Raw, Technique: name, Verdict: pkg.Inconclusive, Detail: "HTTP/2 unavailable: " + err.Error()})
				}
			}
		} else {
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
		}
	}

	if want["H2.TUNNEL.AUTH"] {
		out = append(out, d.tunnelAuthProbe())
	}
	if want["H2.TUNNEL.PATH"] {
		out = append(out, d.tunnelPathProbe())
	}
	return out
}

// h2RoundTrip sends one probe on a fresh HTTP/2 connection and returns the stream response.
func h2RoundTrip(t *pkg.Target, p payloads.H2Probe, timeout time.Duration, insecure bool) (*H2Response, error) {
	c, err := DialH2(t, timeout, insecure)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	id, err := c.SendRequest(p.Method, p.Path, p.Headers, p.Body)
	if err != nil {
		return nil, err
	}
	res := c.ReadStreams([]uint32{id})
	r := res[id]
	if r == nil || (r.Status == 0 && !r.Reset) {
		return nil, fmt.Errorf("no HTTP/2 response on stream %d", id)
	}
	return r, nil
}

func (d *Detector) h2Send(p payloads.H2Probe) (*H2Response, error) {
	return h2RoundTrip(d.Target, p, d.Timeout, d.Insecure)
}

func (d *Detector) tunnelAuthProbe() pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: "H2.TUNNEL.AUTH", Variant: "header-name"}
	path := d.LeakPath
	if path == "" {
		path = "/"
	}
	param := d.LeakParam
	if param == "" {
		param = "search"
	}
	lengths := []int{100, 120, 150, 180, 220, 260, 300, 350, 400}
	if d.LeakLength > 0 {
		lengths = []int{d.LeakLength}
	}
	for _, n := range lengths {
		resp, err := d.h2Send(payloads.TunnelLeak(d.Target, d.Headers, path, param, n))
		if err != nil {
			r.Verdict, r.Detail = pkg.Inconclusive, "HTTP/2 unavailable or no response: "+err.Error()
			return r
		}
		if m := leakKeyRe.FindSubmatch(resp.Body); m != nil {
			r.Verdict = pkg.Vulnerable
			r.Detail = fmt.Sprintf("header-name CRLF with Content-Length %d leaked %s", n, m[0])
			return r
		}
	}
	r.Verdict = pkg.NotVulnerable
	r.Detail = fmt.Sprintf("no front-end headers leaked across %d Content-Length values", len(lengths))
	return r
}

func (d *Detector) tunnelPathProbe() pkg.Result {
	r := pkg.Result{Target: d.Target.Raw, Technique: "H2.TUNNEL.PATH", Variant: "path-crlf"}
	outer := "/?gosmuggler=" + strings.TrimPrefix(randomPath(), "/")
	resp, err := d.h2Send(payloads.TunnelPath(d.Target, d.Headers, outer, randomPath()))
	if err != nil {
		r.Verdict, r.Detail = pkg.Inconclusive, err.Error()
		return r
	}
	trimmed := bytes.TrimLeft(resp.Body, "\r\n\t ")
	if bytes.HasPrefix(trimmed, []byte("HTTP/1.")) {
		line := trimmed
		if i := bytes.Index(line, []byte("\r\n")); i > 0 {
			line = line[:i]
		}
		r.Verdict = pkg.Vulnerable
		r.Detail = fmt.Sprintf("the :path CRLF injection tunnelled a request and the body starts with %q", string(line))
		return r
	}
	r.Verdict = pkg.NotVulnerable
	r.Detail = fmt.Sprintf("status %d, %d body bytes, no nested HTTP/1 response", resp.Status, len(resp.Body))
	return r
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
