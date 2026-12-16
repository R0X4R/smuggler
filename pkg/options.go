package pkg

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/projectdiscovery/goflags"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Options holds command line configuration for a smuggling scan.
type Options struct {
	URL         string
	List        string
	Targets     []string
	RequestFile string
	Send        bool
	H2          bool
	CSD         string
	CSDTrigger  string
	Path        string
	Host        string
	Headers     goflags.StringSlice
	Timeout     int
	Threads     int
	Technique   string
	Techniques  []string
	Mutations   string
	Pause       int
	OutputFile  string
	JSONOutput  bool
	Silent      bool
	NoColor     bool
	Insecure    bool

	Exploit         string
	Confirm         bool
	Force           bool
	AdminPath       string
	DeletePath      string
	DeleteUser      string
	InternalHost    string
	ShortPath       string
	LeakPath        string
	LeakParam       string
	LeakLength      int
	CachePath       string
	CacheTarget     string
	XSS             string
	Pad             int
	Cachebuster     string
	InternalHeaders goflags.StringSlice
}

// ParseOptions parses CLI flags and ensures valid input configuration.
func ParseOptions() (*Options, error) {
	opts := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("smuggler - HTTP/1.1 request smuggling detector")

	// Prevent goflags from creating a config directory on first run
	stubConfig := filepath.Join(os.TempDir(), "smuggler-flags-stub.yaml")
	if _, err := os.Stat(stubConfig); os.IsNotExist(err) {
		_ = os.WriteFile(stubConfig, []byte("# smuggler flagset stub\n"), 0644)
	}
	flagSet.SetConfigFilePath(stubConfig)

	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&opts.URL, "url", "u", "", "Target URL to test"),
		flagSet.StringVarP(&opts.List, "list", "l", "", "File containing target URLs, or - for stdin"),
		flagSet.StringVarP(&opts.RequestFile, "request", "r", "", "Raw HTTP request file to reuse its path, cookies, and headers"),
		flagSet.BoolVar(&opts.Send, "send", false, "Send the -r request once and print the raw response"),
		flagSet.BoolVar(&opts.H2, "h2", false, "Send the -r request over HTTP/2 frames and print the response"),
		flagSet.StringVar(&opts.CSD, "csd", "", "Print a client-side desync snippet targeting this URL using the -r request as the body"),
		flagSet.StringVar(&opts.CSDTrigger, "csd-trigger", "", "Follow-up URL for the --csd snippet, defaults to the target root"),
	)

	flagSet.CreateGroup("request", "Request",
		flagSet.StringVar(&opts.Path, "path", "", "Override the request path for every probe"),
		flagSet.StringVar(&opts.Host, "host", "", "Override the Host header"),
		flagSet.StringSliceVarP(&opts.Headers, "header", "H", nil, "Extra header in 'Name: Value' form", goflags.StringSliceOptions),
		flagSet.BoolVar(&opts.Insecure, "insecure", true, "Skip TLS certificate verification"),
		flagSet.IntVar(&opts.Timeout, "timeout", 5, "Per-request network timeout in seconds"),
	)

	flagSet.CreateGroup("probe", "Probe",
		flagSet.StringVar(&opts.Technique, "technique", "CL.TE,TE.CL,TE.TE,CL.0,DISCREPANCY", "Comma list of CL.TE, TE.CL, TE.TE, CL.0, 0.CL, PAUSE, DISCREPANCY, H2.CL, H2.TE, H2.CRLF, H2.TUNNEL"),
		flagSet.StringVarP(&opts.Mutations, "mutations", "m", "default", "Transfer-Encoding mutation set: fast, default, exhaustive"),
		flagSet.IntVar(&opts.Pause, "pause", 61, "Seconds to hold a request open for the PAUSE probe"),
		flagSet.IntVarP(&opts.Threads, "threads", "t", 10, "Number of concurrent targets"),
	)

	flagSet.CreateGroup("exploit", "Exploit",
		flagSet.StringVar(&opts.Exploit, "exploit", "", "Gated lab recipe: list, h2-auth, h2-cache, admin-clte, admin-tecl"),
		flagSet.BoolVar(&opts.Confirm, "confirm", false, "Actually send exploit requests, without it the recipe prints a dry-run plan"),
		flagSet.BoolVar(&opts.Force, "force", false, "Allow exploit recipes on hosts outside localhost and web-security-academy.net"),
		flagSet.StringVar(&opts.AdminPath, "admin-path", "/admin", "Admin panel path used by exploit recipes and tunnel probes"),
		flagSet.StringVar(&opts.DeletePath, "delete-path", "", "Delete path, defaults to <admin-path>/delete?username=<delete-user>"),
		flagSet.StringVar(&opts.DeleteUser, "delete-user", "carlos", "User to delete in exploit recipes"),
		flagSet.StringVar(&opts.InternalHost, "internal-host", "localhost", "Host header for HTTP/1 admin bypass recipes"),
		flagSet.StringVar(&opts.ShortPath, "short-path", "/login", "Short outer HEAD path used to read a tunnelled response"),
		flagSet.StringVar(&opts.LeakPath, "leak-path", "/", "Reflecting path used by the H2 tunnel leak"),
		flagSet.StringVar(&opts.LeakParam, "leak-param", "search", "Form parameter reflected by the leak path"),
		flagSet.IntVar(&opts.LeakLength, "leak-length", 0, "Content-Length for the leak header, 0 tries several values"),
		flagSet.StringVar(&opts.CachePath, "cache-path", "/", "Path to poison in the h2-cache recipe"),
		flagSet.StringVar(&opts.CacheTarget, "cache-target", "/resources?", "Tunnelled target prefix in the h2-cache recipe"),
		flagSet.StringVar(&opts.XSS, "xss", "<script>alert(1)</script>", "Reflected XSS payload used by the h2-cache recipe"),
		flagSet.IntVar(&opts.Pad, "pad", 8000, "Padding characters appended to the h2-cache tunnelled path"),
		flagSet.StringVar(&opts.Cachebuster, "cachebuster", "", "Optional cachebuster query value for h2-cache"),
		flagSet.StringSliceVarP(&opts.InternalHeaders, "internal-header", "I", nil, "Extra internal header for tunnelled requests", goflags.StringSliceOptions),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&opts.OutputFile, "output", "o", "", "File path to save results"),
		flagSet.BoolVarP(&opts.JSONOutput, "json", "j", false, "Output results as JSON lines"),
		flagSet.BoolVarP(&opts.Silent, "silent", "s", false, "Show only vulnerable and suspicious results"),
		flagSet.BoolVarP(&opts.NoColor, "no-color", "nc", false, "Disable ANSI color output"),
	)

	if err := flagSet.Parse(); err != nil {
		return nil, err
	}
	opts.Targets = flagSet.CommandLine.Args()

	if opts.RequestFile != "" {
		rawURL, rawHeaders, err := ReadRawRequest(opts.RequestFile)
		if err != nil {
			return nil, err
		}
		if opts.URL == "" {
			opts.URL = rawURL
		}
		opts.Headers = goflags.StringSlice(MergeHeaders(rawHeaders, opts.Headers))
	}
	if (opts.Send || opts.H2 || opts.CSD != "") && opts.RequestFile == "" {
		return nil, fmt.Errorf("-send, -h2, and -csd need a raw request file passed with -r")
	}

	var cleanHeaders goflags.StringSlice
	for _, h := range opts.Headers {
		if strings.ContainsAny(h, "\r\n") {
			return nil, fmt.Errorf("header must be a single line: %q", h)
		}
		if !strings.Contains(h, ":") {
			return nil, fmt.Errorf("header is missing a colon: %q", h)
		}
		name, value, _ := strings.Cut(h, ":")
		if strings.EqualFold(strings.TrimSpace(name), "host") {
			if opts.Host == "" {
				opts.Host = strings.TrimSpace(value)
			}
			continue
		}
		cleanHeaders = append(cleanHeaders, h)
	}
	opts.Headers = cleanHeaders

	for _, h := range opts.InternalHeaders {
		if strings.ContainsAny(h, "\r\n") || !strings.Contains(h, ":") {
			return nil, fmt.Errorf("internal header must be 'Name: Value' on one line: %q", h)
		}
	}

	techniques, err := parseTechniques(opts.Technique)
	if err != nil {
		return nil, err
	}
	opts.Techniques = techniques

	switch strings.ToLower(strings.TrimSpace(opts.Mutations)) {
	case "fast", "default", "exhaustive":
		opts.Mutations = strings.ToLower(strings.TrimSpace(opts.Mutations))
	default:
		return nil, fmt.Errorf("unknown mutation level %q", opts.Mutations)
	}

	if opts.Exploit != "" && opts.Exploit != "list" {
		if opts.List != "" || len(opts.Targets) > 0 {
			return nil, fmt.Errorf("exploit recipes take one -u or -r target, not -l or positional targets")
		}
		if opts.URL == "" {
			return nil, fmt.Errorf("exploit recipe %s needs -u or -r", opts.Exploit)
		}
	} else if opts.URL == "" && opts.List == "" && len(opts.Targets) == 0 && HasStdin() {
		// Auto-detect piped standard input when no target is supplied
		opts.List = "-"
	}

	if opts.URL == "" && opts.List == "" && len(opts.Targets) == 0 && opts.Exploit != "list" {
		return nil, fmt.Errorf("target (-u or -l, -r) or piped stdin is required")
	}

	if opts.List != "" && opts.List != "-" {
		stat, err := os.Stat(opts.List)
		if err != nil {
			return nil, fmt.Errorf("targets list file not found: %w", err)
		}
		if stat.IsDir() {
			return nil, fmt.Errorf("targets list path is a directory: %s", opts.List)
		}
	}

	if opts.Timeout <= 0 {
		opts.Timeout = 5
	}
	if opts.Pause <= 0 {
		opts.Pause = 61
	}
	if opts.Threads <= 0 {
		opts.Threads = 10
	}

	return opts, nil
}

// HasStdin returns true if standard input is connected to a pipe or redirected file.
func HasStdin() bool {
	return fileutil.HasStdin()
}

func parseTechniques(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, item := range strings.Split(raw, ",") {
		name := strings.ToUpper(strings.TrimSpace(item))
		switch name {
		case "CL.TE", "TE.CL", "TE.TE", "CL.0", "PAUSE", "DISCREPANCY", "H2.CL", "H2.TE", "H2.CRLF", "H2.TUNNEL.AUTH", "H2.TUNNEL.PATH":
			add(name)
		case "H2.TUNNEL":
			add("H2.TUNNEL.AUTH")
			add("H2.TUNNEL.PATH")
		case "0.CL":
			// The symptom is the same as CL.0, so both names run one probe.
			add("CL.0")
		default:
			return nil, fmt.Errorf("unknown technique %q", item)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one technique is required")
	}
	return out, nil
}
