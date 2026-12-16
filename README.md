# smuggler

A small HTTP/1.1 request smuggling detector written in Go. It builds requests byte by byte over `net.Conn` and `tls.Conn`, because `net/http` normalizes and validates everything you hand it, which ruins the whole test.

The bug it looks for is simple. A front-end proxy and a back-end app read the same request and disagree about where the body ends. The leftover bytes get stapled to the next request on that connection. Everything else is bookkeeping.

## How it checks

Six probes run by default, none of them destructive. The HTTP/2 probes and the two tunnelling checks are opt-in.

CL.TE uses timing. The probe says `Content-Length: 4` and sends a chunked body of `1\r\nA\r\n0\r\n\r\n`. A front-end that trusts Content-Length forwards four bytes, so the back-end reads a chunk size of 1, takes `A`, and then waits forever for the CRLF that never arrives. The probe stalls. A valid chunked control request on the same target answers in milliseconds, so a stall against a fast control is the signal. When it stalls, the scanner sends a second CL.TE probe that smuggles a request for a random missing path, and waits for that path to answer 404. Two signals, one verdict, and the second one removes most of the guesswork from a timing hit.

TE.CL uses a differential. The probe is chunked to the front-end and three bytes long to the back-end, so the back-end stops early and treats the rest as a new request. The scanner sends the probe plus a normal follow-up on one connection. If the leftover bytes come back as 400, 404, or 501 while a clean control pair never does, the back-end parsed garbage as a request line. That is where the 400 in the output comes from.

TE.TE replays the same truncated chunk across a matrix of obfuscated Transfer-Encoding headers. Space before the colon, a leading space in the name, `xchunked`, tabs, trailing spaces, duplicate headers, comma values, quoted values, case games, and control bytes in all four positions. The default set carries 36 headers and the exhaustive set carries 985. If one of them stalls while the control answers, one hop ignored the header and the other honored it. The list is modelled on defparam/smuggler, which is still the reference for this kind of header fuzzing.

CL.0 sends a POST whose body is a complete request for a random missing path, with Content-Length matching the body. A normal back-end eats the body. A back-end that ignores Content-Length on that endpoint parses the body as the next request, and the missing path answers 404 in the same stream. Point it at static files or redirects, those are the endpoints that usually ignore length.

0.CL is the same symptom from the other hop. From outside, a body that turns into a request looks identical whether the back-end ignored Content-Length or the front-end treated the request as having none, so `0.CL` is accepted as another name for the CL.0 probe. Claiming to tell those two apart from a single stream would be a lie.

PAUSE is the server-side pause-based desync. The probe sends headers with a Content-Length, holds the connection open for 61 seconds by default, then sends the body. If the server let the request time out and treated the resumed bytes as a fresh request, the missing path answers during the read. It is not in the default list because it costs a minute per target, and because it depends on the target's own idle timeout matching the pause.

DISCREPANCY is the parser check from the 2025 HTTP/1.1 research. It sends the same request four times, once with a normal Host header, once with a leading space before the name, once with a space before the colon, and once with a fake header carrying the same value. If a masked Host produces a status that neither the normal Host nor the fake header produces, one hop parses that header differently from the other. That is a signal, not a confirmed desync, so it reports `SUS` and stops. It is in the default list because it costs four quick requests and catches chains that no longer behave like a textbook CL.TE.

The default scan does not exploit anything. It confirms the primitive and stops. The gated `--exploit` recipes described below are a separate path, and they only run on localhost or Web Security Academy hosts unless you override it with `--force`.

One limitation worth stating up front. TE.CL is differential, and a single server that ignores Transfer-Encoding can produce the same status pattern as a real desync. Point TE.CL at the actual front-end, not a bare origin, and confirm anything it flags.

## Reading the output

A run against the CL.TE lab looks like this:

```
[INF] Testing 1 target(s) with CL.TE,TE.CL,TE.TE,CL.0,DISCREPANCY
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
./smuggler -r burp-request.txt --timeout 5
./smuggler -r payload.txt --send
./smuggler -r h2-request.txt --h2
./smuggler -r smuggled.txt -csd https://lab.example/
./smuggler -u https://lab.example/ --exploit h2-auth --admin-path /administrator
./smuggler -u https://lab.example/ --exploit h2-auth --admin-path /administrator --confirm
```

Flags:

- `-u, -url` target URL.
- `-l, -list` file of target URLs, or `-` for stdin.
- `-r, -request` raw HTTP request file. The parser takes the method, path, Host, cookies, auth, and every other header, drops the framing headers, and reuses the rest on every probe. `-u` still wins for the destination, which is handy when the request was captured against one host and you want to test another.
- `-send` send the `-r` request once, exactly as written, and print the raw response. This is a repeater for payloads you wrote yourself, not something the scanner generates.
- `-h2` send the `-r` request over HTTP/2 frames and print the status, headers, and body. The request line gives the method and path, Host becomes `:authority`, and every header survives lowercased, including `Content-Length` and `Transfer-Encoding`, so you can hand-craft H2.CL and H2.TE requests. On plain HTTP it uses h2c prior knowledge. On HTTPS it tries ALPN `h2` first, then retries without ALPN for servers with hidden HTTP/2 support.
- `-csd` print a browser snippet for client-side desync. Pass the outer URL here and point `-r` at the request you want the browser to send as the fetch body. The snippet posts it with CORS credentials, then fires the follow-up fetch from `.catch()`.
- `-csd-trigger` follow-up URL for the `-csd` snippet, defaults to the origin root.
- Positional URLs also work, but flag parsing stops at the first one, so `-u` is safer.
- `-path` override the request path for every probe.
- `-host` override the Host header, handy for vhost targets and internal IPs.
- `-H, -header` extra header in `Name: Value` form. Repeat it for more than one. These win over a header with the same name from `-r`. A `Host` header passed here is treated like `-host` so every probe still gets exactly one Host line.
- `-timeout` per-request network timeout in seconds, default 5.
- `-t, -threads` concurrent targets, default 10.
- `-technique` comma list of `CL.TE`, `TE.CL`, `TE.TE`, `CL.0`, `0.CL`, `PAUSE`, `DISCREPANCY`, `H2.CL`, `H2.TE`, `H2.CRLF`, `H2.TUNNEL.AUTH`, `H2.TUNNEL.PATH`. `H2.TUNNEL` is shorthand for both tunnel probes. Defaults to the first four plus DISCREPANCY. The H2 probes are opt-in because they only make sense when the target speaks HTTP/2.
- `-m, -mutations` Transfer-Encoding mutation set for TE.TE: `fast`, `default`, or `exhaustive`.
- `-pause` seconds a PAUSE probe holds the request open, default 61.
- `-o, -output` append results to a file.
- `-j, -json` emit JSON lines.
- `-s, -silent` show only vulnerable and suspicious results.
- `-nc, -no-color` disable ANSI color.
- `-insecure` skip TLS verification, on by default.

Exit codes are boring on purpose. Zero when the scan ran, even when nothing was found. One when the flags are wrong or every target failed.

## Raw requests

Burp makes this easier. Right click a request, copy it, save it, and point `-r` at the file.

```
POST /account/settings HTTP/1.1
Host: target.com
Cookie: session=abc123
Authorization: Bearer eyJ...
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

```

The scanner keeps the path, the cookies, the auth header, and the content type. It throws away `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, and `Expect`, because every probe writes its own framing. `-H` can still override anything from the file. If the request line is absolute, the URL comes from there. Otherwise the Host header decides, and a `:443` Host switches the connection to TLS.

The point is to test the endpoint you are actually looking at, behind the login you actually have. A smuggling bug on an anonymous page is rare. The interesting ones sit behind a session, in an account settings form, an upload, a redirect, or a static asset that a logged-in user touches.

## Gated recipes

The scanner stays detection-only. Lab recipes live behind `--exploit`, and they are gated three ways. They take one target from `-u` or `-r`, never `-l` or stdin. They refuse any host except localhost and `*.web-security-academy.net` unless `--force` is set. And without `--confirm` they only print the requests they would send.

```
./smuggler --exploit list
./smuggler -u https://LAB.web-security-academy.net/ --exploit h2-auth --admin-path /administrator --confirm
./smuggler -u https://LAB.web-security-academy.net/ --exploit h2-cache --cachebuster 1 --confirm
./smuggler -u https://LAB.web-security-academy.net/ --exploit admin-clte --admin-path /manage --confirm
./smuggler -r session.txt --exploit admin-tecl --admin-path /manage --delete-user carlos --confirm
```

Recipes:

- `h2-auth` (lab 19): leaks `X-FRONTEND-KEY` through the reflecting `--leak-path` and `--leak-param`, then tunnels requests in a header name to `--admin-path` and the delete path. Use `--leak-length` when the automatic range misses, `--short-path` for the outer HEAD resource, or pass `-I 'X-FRONTEND-KEY: value'` to skip the leak.
- `h2-cache` (lab 20): tunnels a GET through `:path`, appends `--xss` and `--pad` characters to `--cache-target`, then checks `--cache-path` in the cache. Use `--cachebuster` while testing, then drop it for the final poison.
- `admin-clte` (lab 6): smuggles a CL.TE request for `--admin-path` and the delete path with `--internal-host`, default `localhost`.
- `admin-tecl` (lab 7): same pair through the TE.CL variant.

Paths are never hardcoded to `/admin`. Set `--admin-path` for whatever your target calls its admin panel, and `--delete-path` when the delete URL does not follow the `<admin-path>/delete?username=<delete-user>` pattern. `--delete-user` feeds the derived URL. `-r` supplies cookies and auth headers exactly like a scan.

## Lab coverage

The PortSwigger track has 22 labs. Primitive detection is automated, including the HTTP/2 downgrade, CRLF, and tunnelling probes. Exploitation is called out per lab below.

| Labs | Scenario | Tool status |
| --- | --- | --- |
| 1, 4 | CL.TE, timing and differential | automated |
| 2, 5 | TE.CL, differential | automated |
| 3 | TE.TE, obfuscated header | automated |
| 15 | 0.CL | partial, alias to the CL.0 probe |
| 16 | CL.0 | automated on the path you point it at |
| 22 | pause-based desync | automated, opt-in with `--technique PAUSE` |
| 6, 7 | front-end auth bypass | detect with CL.TE or TE.CL; `--exploit admin-clte` or `admin-tecl` completes it |
| 8 | reveal front-end rewriting | manual, needs a reflection gadget |
| 9, 10 | capture requests, reflected XSS | manual, needs a storage gadget |
| 11 to 14 | H2.CL, H2.TE, CRLF splitting | detected with `--technique H2.CL,H2.TE,H2.CRLF` |
| 17, 18 | cache poisoning and deception | manual after a confirmed desync |
| 19, 20 | HTTP/2 tunnelling | detected with `--technique H2.TUNNEL`; `--exploit h2-auth` or `h2-cache` completes them |
| 21 | client-side desync | manual, `-csd` prints the browser snippet |

Detection is the part that belongs in a scanner. A confirmed primitive is where the scanner stops. For the labs that need a second step, the gated recipe does that step only when you ask for it.

The H2 probes connect with ALPN or without ALPN for hidden HTTP/2 support, send a raw HPACK block over hand-built HEADERS and DATA frames, then check whether the follow-up stream answers like the smuggled request. For an HTTP/2 downgrade target, `H2.CL` sends a zero Content-Length with a request in DATA, `H2.TE` sends a chunked header with a zero chunk and a request after it, and `H2.CRLF` tries the two CRLF injections: a header value that adds Transfer-Encoding and a header value that splits the request. `H2.TUNNEL.AUTH` puts a CRLF in a header name to pull front-end headers into a reflected form field, and `H2.TUNNEL.PATH` puts a CRLF in `:path` and looks for a nested HTTP/1 response in the stream body. On a server that does not speak h2 the result is `INC` with the reason.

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

## What the recent research changed

The 2019 playbook still works on soft targets, but the 2025 and 2026 findings moved the detection goal from "does the probe hang" to "do the hops parse this header differently".

James Kettle's HTTP/1.1 Must Die paper, published in August 2025 and updated that October, is the main source. It introduced masked-header discrepancy detection, the V-H and H-V distinction, 0.CL with an early-response gadget, and Expect-based desync. It also made the business case: over $200,000 in bounties in a two week window, and about $350,000 across the research. The tool now uses the masked-header check as its default first pass.

The same paper documents CVE-2025-32094 in Akamai. The Expect header, vanilla and obfuscated, produced 0.CL and CL.0 desyncs across a CDN and turned into 74 separate customer bounties and a $9,000 award to the researcher. A broken Expect implementation is not exotic, which is why it is on the roadmap.

Other recent entries worth knowing:

- TE.0, published by the Bugcrowd team in 2024, abused front-ends that strip Transfer-Encoding but leave the chunked body to the back-end.
- Chunk extension abuse, published by w4ke in 2025, pushed TE.TE into a new corner. Jetty later shipped an advisory for quoted strings in chunk extensions in April 2026.
- CVE-2026-26365 in Akamai covered custom hop-by-hop header processing.
- CVE-2026-42585 in Netty was a Transfer-Encoding parser flaw.
- CVE-2026-2833 in Pingora was a desync in Cloudflare's proxy.
- CVE-2026-88773 in Citrix NetScaler and CVE-2026-129289 in php-fpm show the same class in an appliance and in a language runtime.
- CRLF-Powered Desync Attacks, published in August 2026, moved the focus from smuggling a request to beheading the whole HTTP stream with CRLF injection.

Disclosed reports back this up. HackerOne #867952 found CL.TE on Helium's console. #919175 turned a load balancer to nginx desync on Basecamp into cache poisoning and paid $1,700. #488147 used smuggling to poison PayPal's sign-in page and paid $18,900. #3589269, filed in March 2026, is a 0.CL desync that cites the HTTP/1.1 Must Die research directly. Smaller reports like #726773 on labs.data.gov and #867577 still paid, which tells you the bug is not confined to giant programs.

The practical takeaway for hunting: do not spray this at every host. Do run it on targets that sit behind a proxy or CDN, on endpoints that return redirects or static files, on authenticated forms, and anywhere the front-end rewrites headers. The parser discrepancy check is cheap, the CL.0 check is cheap, and both are a better use of a request budget than a timing probe against a target that was never going to desync.

## Layout

- `main.go` the entrypoint, signal handling, and output setup.
- `pkg/options.go` goflags parsing, input validation, and technique normalization.
- `pkg/rawrequest.go` the raw request parser and header merge behind `-r`.
- `pkg/console.go` colored console output, JSON lines, and the optional result file.
- `pkg/types.go` target, verdict, and result types.
- `core/lib/targets.go` target loading from flags, files, and stdin.
- `core/lib/probe.go` target parsing, raw dial, response framing, and status extraction.
- `core/lib/send.go` the `-send` raw repeater.
- `core/lib/replay.go` the `-h2` raw replay and the `-csd` snippet printer.
- `core/lib/detect.go` baseline, control, timing, CL.TE confirmation, TE.CL differential, CL.0, PAUSE, DISCREPANCY, and the TE.TE matrix.
- `core/lib/http2.go` the raw HTTP/2 frame writer, HPACK literal encoder, hidden h2 fallback, and response reader.
- `core/lib/h2detect.go` the H2.CL, H2.TE, H2.CRLF, and H2.TUNNEL probes and their baseline.
- `core/lib/exploit.go` the gated `--exploit` recipes and host checks.
- `core/lib/runner.go` the concurrent target loop and summary.
- `core/payloads/` one file per hand-built probe request.
- `core/payloads/clte.go` the truncated chunk that stalls a TE back-end.
- `core/payloads/clte_diff.go` the second CL.TE request that confirms a stall.
- `core/payloads/tecl.go` the request prefix that slips past a CL back-end.
- `core/payloads/mutations.go` the Transfer-Encoding mutation matrix, ported from defparam/smuggler.
- `core/payloads/cl0.go` the body that turns into a request when length is ignored.
- `core/payloads/pause.go` the request split across a long pause.
- `core/payloads/discrepancy.go` the masked Host headers used for the parser check.
- `core/payloads/h2.go` the H2 downgrade and CRLF injection request builders.
- `core/payloads/tunnel.go` the H2 tunnelling builders behind `H2.TUNNEL` and `h2-auth` / `h2-cache`.
- `core/payloads/admin.go` the HTTP/1 CL.TE and TE.CL admin bypass payloads.
- `core/payloads/control.go` the clean POST and valid chunked control requests.
- `core/payloads/get.go` the plain GET used for baselines and follow-ups.
- `core/payloads/request.go` the shared header block every payload starts from.

## Limits

A very slow target can look like a stall. Re-run with a longer timeout and confirm by hand before you believe a timing hit.

The PAUSE probe needs the target's idle timeout to land near the pause you pick. If it reports clean, try a few pause values before you trust that answer.

H2.TUNNEL.AUTH depends on a reflecting endpoint for the leak, so point `--leak-path` and `--leak-param` at yours when the defaults do not fit, or pass `-I` with the internal headers you already know. H2.TUNNEL.PATH depends on the outer HEAD response length and the tunnelled response length, so it can report clean when the outer resource is too short or time out when it is too long. The `h2-cache` recipe's `--pad` is the knob for that mismatch.

Client-side desync is out of scope for the scanner, because the bug lives in a browser connection and needs a fetch snippet rather than a probe. `-csd` prints that snippet so you do not have to quote the body by hand.

The scanner stops at confirmation. The `--exploit` recipes only fire with `--confirm` and only on localhost or academy hosts without `--force`, because a tool that automatically weaponizes smuggling against a live target is a liability.
