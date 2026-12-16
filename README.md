# smuggler

A small HTTP/1.1 request smuggling detector written in Go. It builds requests byte by byte over `net.Conn` and `tls.Conn`, because `net/http` normalizes and validates everything you hand it, which ruins the whole test.

The bug it looks for is simple. A front-end proxy and a back-end app read the same request and disagree about where the body ends. The leftover bytes get stapled to the next request on that connection. Everything else is bookkeeping.

## How it checks

Five probes, none of them destructive.

CL.TE uses timing. The probe says `Content-Length: 4` and sends a chunked body of `1\r\nA\r\n0\r\n\r\n`. A front-end that trusts Content-Length forwards four bytes, so the back-end reads a chunk size of 1, takes `A`, and then waits forever for the CRLF that never arrives. The probe stalls. A valid chunked control request on the same target answers in milliseconds, so a stall against a fast control is the signal. When it stalls, the scanner sends a second CL.TE probe that smuggles a request for a random missing path, and waits for that path to answer 404. Two signals, one verdict, and the second one removes most of the guesswork from a timing hit.

TE.CL uses a differential. The probe is chunked to the front-end and three bytes long to the back-end, so the back-end stops early and treats the rest as a new request. The scanner sends the probe plus a normal follow-up on one connection. If the leftover bytes come back as 400, 404, or 501 while a clean control pair never does, the back-end parsed garbage as a request line. That is where the 400 in the output comes from.

TE.TE replays the same truncated chunk across a matrix of obfuscated Transfer-Encoding headers. Space before the colon, a leading space in the name, `xchunked`, tabs, trailing spaces, duplicate headers, comma values, quoted values, case games, and control bytes in all four positions. The default set carries 36 headers and the exhaustive set carries 985. If one of them stalls while the control answers, one hop ignored the header and the other honored it. The list is modelled on defparam/smuggler, which is still the reference for this kind of header fuzzing.

CL.0 sends a POST whose body is a complete request for a random missing path, with Content-Length matching the body. A normal back-end eats the body. A back-end that ignores Content-Length on that endpoint parses the body as the next request, and the missing path answers 404 in the same stream. Point it at static files or redirects, those are the endpoints that usually ignore length.

0.CL is the same symptom from the other hop. From outside, a body that turns into a request looks identical whether the back-end ignored Content-Length or the front-end treated the request as having none, so `0.CL` is accepted as another name for the CL.0 probe. Claiming to tell those two apart from a single stream would be a lie.

PAUSE is the server-side pause-based desync. The probe sends headers with a Content-Length, holds the connection open for 61 seconds by default, then sends the body. If the server let the request time out and treated the resumed bytes as a fresh request, the missing path answers during the read. It is not in the default list because it costs a minute per target, and because it depends on the target's own idle timeout matching the pause.

Nothing here exploits. It confirms the primitive and stops. Bypass, capture, cache poisoning, and tunnelling stay manual.

One limitation worth stating up front. TE.CL is differential, and a single server that ignores Transfer-Encoding can produce the same status pattern as a real desync. Point TE.CL at the actual front-end, not a bare origin, and confirm anything it flags.

## Reading the output

A run against the CL.TE lab looks like this:

```
[INF] Testing 1 target(s) with CL.TE,TE.CL,TE.TE,CL.0
[INF] Verdicts: VUL vulnerable, SUS suspicious, INC inconclusive, SKP skipped
[INF] http://127.0.0.1:8080/ responds 200 in 4ms
[VUL] http://127.0.0.1:8080/ CL.TE/timing probe stalled 2.00s and the smuggled request answered 404
[SKP] http://127.0.0.1:8080/ TE.CL CL.TE already confirms this stack
[SKP] http://127.0.0.1:8080/ TE.TE CL.TE already confirms this stack
[SUC] Scan complete: 1 confirmed or suspicious probe result(s)
```

Read each line from left to right. The prefix is the verdict, then the target, then the probe, then a plain sentence about what happened.

- `VUL` means the probe confirmed the primitive. This is the one to act on.
- `SUS` is a middle ground, for example a connection that closes without a response. Look at it, but do not trust it yet.
- `INC` means the probe ran but the answer proved nothing, usually because nothing came back before the timeout.
- `SKP` means the probe was not run because it cannot add information. A stack cannot be both CL.TE and TE.CL, so once CL.TE is confirmed, the other directions are skipped instead of burning a timeout.

A target that comes back clean prints no verdict lines at all. Only the baseline line and the closing summary appear, which keeps a clean scan to two lines.

The CL.TE line above says the probe waited out the full two second timeout, and a second probe proved the point by getting a 404 for a path that only exists inside the smuggled body. That is the gap the bug creates, and nobody had to read a packet capture to see it.

A CL.0 hit reads differently, because there is no timeout involved:

```
[VUL] http://127.0.0.1:8084/resources/blog.svg CL.0/differential the body was parsed as a request and /gosmuggler-c70772cbf6f0 answered 404
```

That says the back-end answered the POST, then answered a path that was only ever sent inside the POST body. The body became a request.

## Build

```
go build -o smuggler .
```

## Usage

```
./smuggler -u https://target.com/ --timeout 5
./smuggler -l targets.txt -j -o results.jsonl
cat targets.txt | ./smuggler -s
```

Flags:

- `-u, -url` target URL.
- `-l, -list` file of target URLs, or `-` for stdin.
- Positional URLs also work, but flag parsing stops at the first one, so `-u` is safer.
- `-path` override the request path for every probe.
- `-host` override the Host header, handy for vhost targets and internal IPs.
- `-H, -header` extra header in `Name: Value` form. Repeat it for more than one.
- `-timeout` per-request network timeout in seconds, default 5.
- `-t, -threads` concurrent targets, default 10.
- `-technique` comma list of `CL.TE`, `TE.CL`, `TE.TE`, `CL.0`, `0.CL`, `PAUSE`. Defaults to the first four.
- `-m, -mutations` Transfer-Encoding mutation set for TE.TE: `fast`, `default`, or `exhaustive`.
- `-pause` seconds a PAUSE probe holds the request open, default 61.
- `-o, -output` append results to a file.
- `-j, -json` emit JSON lines.
- `-s, -silent` show only vulnerable and suspicious results.
- `-nc, -no-color` disable ANSI color.
- `-insecure` skip TLS verification, on by default.

Exit codes are boring on purpose. Zero when the scan ran, even when nothing was found. One when the flags are wrong or every target failed.

## Local lab

`lab/` holds a two hop setup you can run with Docker. The front-ends and back-ends are tiny Go servers with a switchable framing parser, so the disagreement is deliberate and reproducible.

```
cd lab
docker compose up -d --build
```

Ports:

- `8080` CL front-end to TE back-end, the CL.TE case.
- `8081` TE front-end to CL back-end, the TE.CL case.
- `8082` a bare TE server, useful as a clean control that must not be flagged.
- `8083` a bare CL server, useful for seeing the TE.CL limitation described above.
- `8084` a back-end that ignores Content-Length under `/resources`, the CL.0 case.

```
./smuggler -u http://127.0.0.1:8080/ --timeout 2
./smuggler -u http://127.0.0.1:8081/hello --timeout 2
./smuggler -u http://127.0.0.1:8082/ --timeout 2
./smuggler -u http://127.0.0.1:8084/resources/blog.svg --timeout 2 --technique CL.0
```

Expected results:

- `8080` prints one `VUL` for CL.TE and `SKP` for the other two.
- `8081` prints `VUL` for TE.CL and nothing else, because the clear results stay hidden.
- `8082` prints no verdict lines at all, just the baseline and the closing summary.
- `8084` prints `VUL` for CL.0 on a `/resources` path, and stays quiet on `/hello`.

If your output matches that, the tool works and you just reproduced both bugs on your own machine. `lab/README.md` has the full walkthrough, including the ports, the manual curl checks, and the expected lines for each one.

The lab is test scaffolding, so it lives in `.git/info/exclude` and never gets committed.

## Layout

- `main.go` the entrypoint, signal handling, and output setup.
- `pkg/options.go` goflags parsing, input validation, and technique normalization.
- `pkg/console.go` colored console output, JSON lines, and the optional result file.
- `pkg/types.go` target, verdict, and result types.
- `core/lib/targets.go` target loading from flags, files, and stdin.
- `core/lib/probe.go` target parsing, raw dial, response framing, and status extraction.
- `core/lib/detect.go` baseline, control, timing, CL.TE confirmation, TE.CL differential, CL.0, PAUSE, and the TE.TE matrix.
- `core/lib/runner.go` the concurrent target loop and summary.
- `core/payloads/` one file per hand-built probe request.
- `core/payloads/clte.go` the truncated chunk that stalls a TE back-end.
- `core/payloads/clte_diff.go` the second CL.TE request that confirms a stall.
- `core/payloads/tecl.go` the request prefix that slips past a CL back-end.
- `core/payloads/mutations.go` the Transfer-Encoding mutation matrix, ported from defparam/smuggler.
- `core/payloads/cl0.go` the body that turns into a request when length is ignored.
- `core/payloads/pause.go` the request split across a long pause.
- `core/payloads/control.go` the clean POST and valid chunked control requests.
- `core/payloads/get.go` the plain GET used for baselines and follow-ups.
- `core/payloads/request.go` the shared header block every payload starts from.

## Limits

A very slow target can look like a stall. Re-run with a longer timeout and confirm by hand before you believe a timing hit.

The PAUSE probe needs the target's idle timeout to land near the pause you pick. If it reports clean, try a few pause values before you trust that answer.

Only HTTP/1.1 for now. H2.CL, H2.TE, request tunnelling, and CRLF injection need an HTTP/2 client with raw frame control, which is a separate job. Client-side desync is also out of scope here, because it belongs in the browser and not in a scanner.

The scanner stops at confirmation. That is deliberate. A tool that automatically weaponizes smuggling against a live target is a liability.
