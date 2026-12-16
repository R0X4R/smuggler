# smuggler

<p align="center">
  <img src="https://img.shields.io/badge/go-%2300ADD8.svg?style=for-the-badge&logo=go&logoColor=white" alt="Go">
  <img src="https://img.shields.io/github/license/R0X4R/smuggler?style=for-the-badge" alt="License">
  <a href="https://github.com/R0X4R/smuggler/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/R0X4R/smuggler/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white" alt="CI"></a>
  <a href="https://github.com/R0X4R/smuggler/releases"><img src="https://img.shields.io/github/v/release/R0X4R/smuggler?include_prereleases&style=for-the-badge&logo=github&logoColor=white" alt="Release"></a>
  <img src="https://img.shields.io/github/downloads/R0X4R/smuggler/total?style=for-the-badge&logo=github&logoColor=white" alt="Downloads">
  <a href="https://github.com/R0X4R/smuggler/pkgs/container/smuggler"><img src="https://img.shields.io/badge/docker-%230db7ed.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Docker"></a>
  <img src="https://img.shields.io/badge/use%20authorized%20testing%20only-%23b60205.svg?style=for-the-badge" alt="Authorized testing only">
</p>

A small Go tool that finds HTTP request smuggling bugs. It writes requests byte by byte over `net.Conn` and `tls.Conn`. It skips `net/http` on purpose, because Go's HTTP client cleans up requests and hides the bug.

The bug is simple. A front-end proxy and a back-end app disagree about where a request ends. The extra bytes become the next request.

## Installation

### Go install

```bash
go install -v github.com/R0X4R/smuggler@latest
```

### Build from source

```bash
git clone https://github.com/R0X4R/smuggler.git && cd smuggler && go build -o smuggler .
```

Or put the binary in `$GOPATH/bin`:

```bash
git clone https://github.com/R0X4R/smuggler.git && cd smuggler && go install -v
```

### Docker

Images build for `linux/amd64` and `linux/arm64`.

```bash
docker pull ghcr.io/r0x4r/smuggler:latest
# or
docker pull aumeshan/smuggler:latest
```

Run it:

```bash
docker run --rm -i ghcr.io/r0x4r/smuggler -u https://target.com/ --timeout 5
docker run --rm -i -v "$(pwd)":/data ghcr.io/r0x4r/smuggler -r /data/request.txt --timeout 5
docker run --rm -i -v "$(pwd)":/data ghcr.io/r0x4r/smuggler -u https://target.com/ -o /data/results.txt
```

Build the image yourself:

```bash
docker build -t smuggler .
docker run --rm -i smuggler -h
```

## Verdicts

<table width="100%">
  <thead>
    <tr>
      <th>Code</th>
      <th>Meaning</th>
      <th>What to do</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>VUL</code></td>
      <td>Probe confirmed the bug.</td>
      <td>Trust it, then check by hand.</td>
    </tr>
    <tr>
      <td><code>SUS</code></td>
      <td>A signal, not proof.</td>
      <td>Look closer.</td>
    </tr>
    <tr>
      <td><code>INC</code></td>
      <td>Probe ran but learned nothing.</td>
      <td>Try a longer timeout or check by hand.</td>
    </tr>
    <tr>
      <td><code>SKP</code></td>
      <td>Probe was skipped.</td>
      <td>Nothing. Another probe already answered.</td>
    </tr>
  </tbody>
</table>

Clean targets print no verdict lines. You only see the baseline and the summary.

Sample output:

```bash
[INF] Testing 1 target(s) with CL.TE,TE.CL,TE.TE,CL.0,DISCREPANCY
[INF] Verdicts: VUL vulnerable, SUS suspicious, INC inconclusive, SKP skipped
[INF] http://127.0.0.1:8080/ responds 200 in 4ms
[VUL] http://127.0.0.1:8080/ CL.TE/timing probe stalled 2.00s and the smuggled request answered 404
[SKP] http://127.0.0.1:8080/ TE.CL CL.TE already confirms this stack
[SKP] http://127.0.0.1:8080/ TE.TE CL.TE already confirms this stack
[SUC] Scan complete: 1 confirmed or suspicious probe result(s)
```

## Probes

Six probes run by default. The rest are opt-in.

<table width="100%">
  <thead>
    <tr>
      <th>Probe</th>
      <th>Default</th>
      <th>What it does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>CL.TE</code></td>
      <td>yes</td>
      <td>Sends <code>Content-Length: 4</code> with a chunked body that stops half way. A TE back-end waits, so the probe stalls. A second probe smuggles a GET for a random missing path and looks for a 404.</td>
    </tr>
    <tr>
      <td><code>TE.CL</code></td>
      <td>yes</td>
      <td>Sends a chunked body that is three bytes long to a CL back-end. The back-end stops early. Leftover bytes hit the follow-up request and come back as 400, 404, or 501.</td>
    </tr>
    <tr>
      <td><code>TE.TE</code></td>
      <td>yes</td>
      <td>Replays the same cut chunk with bad <code>Transfer-Encoding</code> headers. Spaces, tabs, case games, duplicates, commas, quotes, and control bytes. Use <code>-m fast</code> (6), <code>default</code> (36), or <code>exhaustive</code> (985).</td>
    </tr>
    <tr>
      <td><code>CL.0</code></td>
      <td>yes</td>
      <td>Sends a POST with a full request in the body. If the back-end ignores <code>Content-Length</code>, the body runs as a request. Best on static files and redirects.</td>
    </tr>
    <tr>
      <td><code>0.CL</code></td>
      <td>alias</td>
      <td>Runs the <code>CL.0</code> probe. From outside, both cases look the same.</td>
    </tr>
    <tr>
      <td><code>DISCREPANCY</code></td>
      <td>yes</td>
      <td>Sends normal and masked <code>Host</code> headers. A different status means one hop parsed the header in another way. Reports <code>SUS</code>.</td>
    </tr>
    <tr>
      <td><code>PAUSE</code></td>
      <td>opt-in</td>
      <td>Sends headers, waits 61 seconds, then sends the body. Catches pause-based desync. Slow. Use <code>--technique PAUSE</code>.</td>
    </tr>
    <tr>
      <td><code>H2.CL</code></td>
      <td>opt-in</td>
      <td>Sends HTTP/2 with <code>content-length: 0</code> and a request in the body.</td>
    </tr>
    <tr>
      <td><code>H2.TE</code></td>
      <td>opt-in</td>
      <td>Sends HTTP/2 with <code>transfer-encoding: chunked</code> and a zero chunk plus a request.</td>
    </tr>
    <tr>
      <td><code>H2.CRLF</code></td>
      <td>opt-in</td>
      <td>Puts <code>\r\n</code> in a header value. One probe adds <code>Transfer-Encoding</code>, one splits the request.</td>
    </tr>
    <tr>
      <td><code>H2.TUNNEL.AUTH</code></td>
      <td>opt-in</td>
      <td>Puts <code>\r\n</code> in a header name. Pulls front-end headers into a reflected form field.</td>
    </tr>
    <tr>
      <td><code>H2.TUNNEL.PATH</code></td>
      <td>opt-in</td>
      <td>Puts <code>\r\n</code> in <code>:path</code>. Looks for a nested HTTP/1 response in the stream body.</td>
    </tr>
  </tbody>
</table>

`H2.TUNNEL` runs both tunnel probes.

The default scan never exploits. It confirms the bug and stops. Lab recipes live behind `--exploit` and need `--confirm`.

TE.CL note: a single server that ignores `Transfer-Encoding` can look like TE.CL. Point it at the real front-end, not a bare origin.

## Flags

### Input and request

<table width="100%">
  <thead>
    <tr>
      <th>Flag</th>
      <th>Default</th>
      <th>What it does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>-u, -url</code></td>
      <td>none</td>
      <td>Target URL.</td>
    </tr>
    <tr>
      <td><code>-l, -list</code></td>
      <td>none</td>
      <td>File of target URLs. Use <code>-</code> for stdin.</td>
    </tr>
    <tr>
      <td><code>-r, -request</code></td>
      <td>none</td>
      <td>Raw HTTP request file. Keeps path, cookies, auth, and headers. Drops framing headers.</td>
    </tr>
    <tr>
      <td><code>-send</code></td>
      <td>off</td>
      <td>Sends the <code>-r</code> request once as written and prints the raw response.</td>
    </tr>
    <tr>
      <td><code>-h2</code></td>
      <td>off</td>
      <td>Sends the <code>-r</code> request over HTTP/2 frames. Keeps <code>Content-Length</code> and <code>Transfer-Encoding</code>.</td>
    </tr>
    <tr>
      <td><code>-csd</code></td>
      <td>none</td>
      <td>Prints a browser <code>fetch()</code> snippet for client-side desync. Put the outer URL here and the smuggled request in <code>-r</code>.</td>
    </tr>
    <tr>
      <td><code>-csd-trigger</code></td>
      <td>origin root</td>
      <td>Follow-up URL for the <code>-csd</code> snippet.</td>
    </tr>
    <tr>
      <td><code>-path</code></td>
      <td>none</td>
      <td>Override the path for every probe.</td>
    </tr>
    <tr>
      <td><code>-host</code></td>
      <td>none</td>
      <td>Override the Host header. Useful for vhosts and internal IPs.</td>
    </tr>
    <tr>
      <td><code>-H, -header</code></td>
      <td>none</td>
      <td>Extra header as <code>Name: Value</code>. Repeat to add more. Beats a header from <code>-r</code>. A <code>Host</code> header here acts like <code>-host</code>.</td>
    </tr>
    <tr>
      <td><code>-timeout</code></td>
      <td><code>5</code></td>
      <td>Network timeout in seconds.</td>
    </tr>
    <tr>
      <td><code>-t, -threads</code></td>
      <td><code>10</code></td>
      <td>Number of targets to scan at once.</td>
    </tr>
    <tr>
      <td><code>-insecure</code></td>
      <td>on</td>
      <td>Skip TLS checks.</td>
    </tr>
    <tr>
      <td><code>-technique</code></td>
      <td><code>CL.TE,TE.CL,TE.TE,CL.0,DISCREPANCY</code></td>
      <td>Comma list of probes. See the Probes table.</td>
    </tr>
    <tr>
      <td><code>-m, -mutations</code></td>
      <td><code>default</code></td>
      <td>TE.TE header set: <code>fast</code>, <code>default</code>, or <code>exhaustive</code>.</td>
    </tr>
    <tr>
      <td><code>-pause</code></td>
      <td><code>61</code></td>
      <td>Seconds a PAUSE probe waits before the body.</td>
    </tr>
  </tbody>
</table>

Positional URLs work too. Flags must come first, so `-u` is safer.

### Output

<table width="100%">
  <thead>
    <tr>
      <th>Flag</th>
      <th>What it does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>-o, -output</code></td>
      <td>Append results to a file.</td>
    </tr>
    <tr>
      <td><code>-j, -json</code></td>
      <td>Print JSON lines. Errors go to stderr.</td>
    </tr>
    <tr>
      <td><code>-s, -silent</code></td>
      <td>Show only <code>VUL</code> and <code>SUS</code> lines.</td>
    </tr>
    <tr>
      <td><code>-nc, -no-color</code></td>
      <td>Turn off color.</td>
    </tr>
  </tbody>
</table>

Exit codes: `0` when the scan ran. `1` for bad flags or when every target failed.

## Raw requests

Save a Burp request to a file and pass it with `-r`.

```
POST /account/settings HTTP/1.1
Host: target.com
Cookie: session=abc123
Authorization: Bearer eyJ...
Content-Type: application/x-www-form-urlencoded
Content-Length: 0

```

<table width="100%">
  <thead>
    <tr>
      <th>Part</th>
      <th>What happens</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Path, cookies, auth, other headers</td>
      <td>Kept and reused on every probe.</td>
    </tr>
    <tr>
      <td><code>Host</code>, <code>Content-Length</code>, <code>Transfer-Encoding</code>, <code>Connection</code>, <code>Upgrade</code>, <code>Expect</code></td>
      <td>Dropped. Each probe writes its own framing.</td>
    </tr>
    <tr>
      <td>URL</td>
      <td>Comes from an absolute request line. Else from <code>Host</code>. A <code>:443</code> Host uses TLS.</td>
    </tr>
    <tr>
      <td><code>-u</code> and <code>-H</code></td>
      <td>Win over the file.</td>
    </tr>
  </tbody>
</table>

Use this to test the page behind your login. Anonymous pages rarely show smuggling bugs. Account forms, uploads, redirects, and static files are better spots.

## Gated recipes

Recipes do the lab step for you. They are off by default.

<table width="100%">
  <thead>
    <tr>
      <th>Gate</th>
      <th>Rule</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Target</td>
      <td>One target from <code>-u</code> or <code>-r</code>. No <code>-l</code>, no stdin, no positional targets.</td>
    </tr>
    <tr>
      <td>Host</td>
      <td>Localhost and <code>*.web-security-academy.net</code> only. <code>--force</code> allows other hosts.</td>
    </tr>
    <tr>
      <td>Send</td>
      <td>Dry run by default. Add <code>--confirm</code> to send.</td>
    </tr>
  </tbody>
</table>

<table width="100%">
  <thead>
    <tr>
      <th>Recipe</th>
      <th>Lab</th>
      <th>What it does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>h2-auth</code></td>
      <td>19</td>
      <td>Leaks <code>X-FRONTEND-KEY</code> through <code>--leak-path</code> and <code>--leak-param</code>. Tunnels requests in a header name to <code>--admin-path</code> and the delete path.</td>
    </tr>
    <tr>
      <td><code>h2-cache</code></td>
      <td>20</td>
      <td>Tunnels a GET through <code>:path</code> with <code>--xss</code> and <code>--pad</code> on <code>--cache-target</code>. Then checks <code>--cache-path</code>.</td>
    </tr>
    <tr>
      <td><code>admin-clte</code></td>
      <td>6</td>
      <td>Smuggles a CL.TE request to <code>--admin-path</code> and the delete path. Uses <code>--internal-host</code>.</td>
    </tr>
    <tr>
      <td><code>admin-tecl</code></td>
      <td>7</td>
      <td>Same, using TE.CL.</td>
    </tr>
  </tbody>
</table>

### Exploit flags

No path is hardcoded to `/admin`.

<table width="100%">
  <thead>
    <tr>
      <th>Flag</th>
      <th>Default</th>
      <th>What it does</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>--exploit</code></td>
      <td>none</td>
      <td>Recipe name. Use <code>list</code> to print all recipes.</td>
    </tr>
    <tr>
      <td><code>--confirm</code></td>
      <td>off</td>
      <td>Send the recipe requests. Without it you only get a dry run.</td>
    </tr>
    <tr>
      <td><code>--force</code></td>
      <td>off</td>
      <td>Allow hosts outside localhost and <code>*.web-security-academy.net</code>.</td>
    </tr>
    <tr>
      <td><code>--admin-path</code></td>
      <td><code>/admin</code></td>
      <td>Admin panel path. Example: <code>/administrator</code> or <code>/manage</code>.</td>
    </tr>
    <tr>
      <td><code>--delete-path</code></td>
      <td><code>&lt;admin-path&gt;/delete?username=&lt;delete-user&gt;</code></td>
      <td>Full delete URL. Overrides the derived path.</td>
    </tr>
    <tr>
      <td><code>--delete-user</code></td>
      <td><code>carlos</code></td>
      <td>User name used in the derived delete URL.</td>
    </tr>
    <tr>
      <td><code>--internal-host</code></td>
      <td><code>localhost</code></td>
      <td>Host header for the smuggled HTTP/1 admin request.</td>
    </tr>
    <tr>
      <td><code>--short-path</code></td>
      <td><code>/login</code></td>
      <td>Short outer HEAD path for reading a tunnelled response.</td>
    </tr>
    <tr>
      <td><code>--leak-path</code></td>
      <td><code>/</code></td>
      <td>Page that reflects your input.</td>
    </tr>
    <tr>
      <td><code>--leak-param</code></td>
      <td><code>search</code></td>
      <td>Form field that is reflected.</td>
    </tr>
    <tr>
      <td><code>--leak-length</code></td>
      <td><code>0</code></td>
      <td>Fixed <code>Content-Length</code> for the leak probe. <code>0</code> tries a range.</td>
    </tr>
    <tr>
      <td><code>--cache-path</code></td>
      <td><code>/</code></td>
      <td>Page to poison in <code>h2-cache</code>.</td>
    </tr>
    <tr>
      <td><code>--cache-target</code></td>
      <td><code>/resources?</code></td>
      <td>Tunnelled target prefix in <code>h2-cache</code>.</td>
    </tr>
    <tr>
      <td><code>--xss</code></td>
      <td><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></td>
      <td>Payload in the <code>h2-cache</code> tunnelled path.</td>
    </tr>
    <tr>
      <td><code>--pad</code></td>
      <td><code>8000</code></td>
      <td>Number of <code>A</code> chars added to the tunnelled path.</td>
    </tr>
    <tr>
      <td><code>--cachebuster</code></td>
      <td>none</td>
      <td>Extra query value for safe testing. Drop it for the final poison.</td>
    </tr>
    <tr>
      <td><code>-I, --internal-header</code></td>
      <td>none</td>
      <td>Extra internal header for tunnelled requests. Can override a default.</td>
    </tr>
  </tbody>
</table>

### Recipe commands

To list all recipes:

```bash
smuggler --exploit list
```

To exploit lab 19 with a custom admin path:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit h2-auth --admin-path /administrator
```

To skip the leak with a known key:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit h2-auth --admin-path /administrator -I 'X-FRONTEND-KEY: 1234'
```

To set the delete path, short path, leak path, leak param, and leak length:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit h2-auth --admin-path /administrator --delete-path '/administrator/delete?username=carlos' --short-path /login --leak-path / --leak-param search --leak-length 180
```

To exploit lab 20 and check the cache:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit h2-cache --cache-path /home --cache-target '/static?' --xss '<script>alert(1)</script>' --pad 16 --cachebuster 42
```

To exploit lab 6 with CL.TE:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit admin-clte --admin-path /manage --internal-host admin.internal --delete-path '/internal/remove?user=carlos'
```

To exploit lab 7 with TE.CL:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit admin-tecl --admin-path /manage --delete-user bob
```

To send the recipe instead of a dry run:

```bash
smuggler -u https://LAB.web-security-academy.net/ --exploit admin-clte --confirm
```

To allow a host outside localhost and academy labs:

```bash
smuggler -u https://example.com/ --exploit admin-clte --force
```

Use `--force` only on hosts you own or have written permission to test.

## Lab coverage

There are 22 PortSwigger labs.

<table width="100%">
  <thead>
    <tr>
      <th>Labs</th>
      <th>Topic</th>
      <th>Tool</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>1, 4</td>
      <td>CL.TE timing and differential</td>
      <td>Automated.</td>
    </tr>
    <tr>
      <td>2, 5</td>
      <td>TE.CL differential</td>
      <td>Automated.</td>
    </tr>
    <tr>
      <td>3</td>
      <td>TE.TE obfuscated header</td>
      <td>Automated.</td>
    </tr>
    <tr>
      <td>6, 7</td>
      <td>Front-end auth bypass</td>
      <td>Detect, then <code>--exploit admin-clte</code> or <code>admin-tecl</code>.</td>
    </tr>
    <tr>
      <td>8</td>
      <td>Reveal front-end rewriting</td>
      <td>Manual. Needs a page that reflects input.</td>
    </tr>
    <tr>
      <td>9, 10</td>
      <td>Capture requests, reflected XSS</td>
      <td>Manual. Needs a storage gadget.</td>
    </tr>
    <tr>
      <td>11 to 14</td>
      <td>H2.CL, H2.TE, CRLF splitting</td>
      <td>Detect with <code>--technique H2.CL,H2.TE,H2.CRLF</code>.</td>
    </tr>
    <tr>
      <td>15</td>
      <td>0.CL</td>
      <td>Alias to the CL.0 probe.</td>
    </tr>
    <tr>
      <td>16</td>
      <td>CL.0</td>
      <td>Automated on the path you pick.</td>
    </tr>
    <tr>
      <td>17, 18</td>
      <td>Cache poisoning and deception</td>
      <td>Manual after a confirmed desync.</td>
    </tr>
    <tr>
      <td>19, 20</td>
      <td>HTTP/2 tunnelling</td>
      <td>Detect with <code>--technique H2.TUNNEL</code>. Complete with <code>--exploit h2-auth</code> or <code>h2-cache</code>.</td>
    </tr>
    <tr>
      <td>21</td>
      <td>Client-side desync</td>
      <td>Manual. <code>-csd</code> prints the browser snippet.</td>
    </tr>
    <tr>
      <td>22</td>
      <td>Pause-based desync</td>
      <td>Automated with <code>--technique PAUSE</code>.</td>
    </tr>
  </tbody>
</table>

H2 probes use raw HEADERS and DATA frames. They try ALPN, then retry without ALPN for hidden HTTP/2 support. If the target has no h2, you get `INC` with the reason.

## Local lab

`lab/` has a two-hop Docker setup. Small Go servers sit on each side. You can switch how each side reads body length, so the bug shows up on purpose.

```
cd lab
docker compose up -d --build
```

<table width="100%">
  <thead>
    <tr>
      <th>Port</th>
      <th>Setup</th>
      <th>Good for</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>8080</code></td>
      <td>CL front-end to TE back-end</td>
      <td>CL.TE</td>
    </tr>
    <tr>
      <td><code>8081</code></td>
      <td>TE front-end to CL back-end</td>
      <td>TE.CL</td>
    </tr>
    <tr>
      <td><code>8082</code></td>
      <td>Bare TE server</td>
      <td>Clean control. Should stay quiet.</td>
    </tr>
    <tr>
      <td><code>8083</code></td>
      <td>Bare CL server</td>
      <td>Shows the TE.CL single-server limit.</td>
    </tr>
    <tr>
      <td><code>8084</code></td>
      <td>Back-end ignores length under <code>/resources</code></td>
      <td>CL.0</td>
    </tr>
  </tbody>
</table>

```
smuggler -u http://127.0.0.1:8080/ --timeout 2
smuggler -u http://127.0.0.1:8081/hello --timeout 2
smuggler -u http://127.0.0.1:8082/ --timeout 2
smuggler -u http://127.0.0.1:8084/resources/blog.svg --timeout 2 --technique CL.0
```

<table width="100%">
  <thead>
    <tr>
      <th>Port</th>
      <th>Expected</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><code>8080</code></td>
      <td>One <code>VUL</code> for CL.TE. <code>SKP</code> for TE.CL and TE.TE.</td>
    </tr>
    <tr>
      <td><code>8081</code></td>
      <td>One <code>VUL</code> for TE.CL. Clear results stay hidden.</td>
    </tr>
    <tr>
      <td><code>8082</code></td>
      <td>No verdict lines. Just baseline and summary.</td>
    </tr>
    <tr>
      <td><code>8084</code></td>
      <td><code>VUL</code> for CL.0 on <code>/resources</code>. Quiet on <code>/hello</code>.</td>
    </tr>
  </tbody>
</table>

The lab is test scaffolding. It is listed in `.git/info/exclude` and is not committed.

## Limits

<table width="100%">
  <thead>
    <tr>
      <th>Limit</th>
      <th>What to do</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>A slow target can look like a stall.</td>
      <td>Use a longer timeout. Check by hand.</td>
    </tr>
    <tr>
      <td>PAUSE must match the target timeout.</td>
      <td>Try a few <code>--pause</code> values.</td>
    </tr>
    <tr>
      <td>TE.CL flags a bare CL server.</td>
      <td>Point it at the real front-end.</td>
    </tr>
    <tr>
      <td>H2.TUNNEL.AUTH needs a reflecting page.</td>
      <td>Set <code>--leak-path</code> and <code>--leak-param</code>, or pass <code>-I</code>.</td>
    </tr>
    <tr>
      <td>H2.TUNNEL.PATH depends on response lengths.</td>
      <td>Adjust the outer path. For <code>h2-cache</code>, tune <code>--pad</code>.</td>
    </tr>
    <tr>
      <td>H2 probes can miss with two streams on one connection.</td>
      <td>Ordering is up to the front-end. Check by hand.</td>
    </tr>
    <tr>
      <td>Client-side desync lives in the browser.</td>
      <td>Use <code>-csd</code> to print the snippet.</td>
    </tr>
    <tr>
      <td>Exploits are dangerous on live targets.</td>
      <td>Recipes need <code>--confirm</code> and stay on lab hosts unless <code>--force</code>.</td>
    </tr>
  </tbody>
</table>
