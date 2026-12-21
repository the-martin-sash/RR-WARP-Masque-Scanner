package main

// MASQUE fork: does a site open through the tunnel? Behind -youtube and -site.
// A TCP connect or a finished TLS handshake is not enough to say yes: only an
// HTTPS answer with a certificate valid for that name counts.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// One lookup inside the tunnel is resent only after 5 s, so a shorter limit
	// would turn a single lost DNS packet into "the site is blocked".
	siteMinTimeout = 8 * time.Second
	siteMax        = 3
	siteMaxHostLen = 253
	// Some sites answer 403 to anything that does not look like a browser.
	siteUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

type siteTarget struct {
	host string // as the user wrote it: name or name:port
	path string
}

// The page itself and the network the video is served from: the second one is
// what gets throttled or blocked on its own.
var youtubeTargets = []siteTarget{
	{"www.youtube.com", "/generate_204"},
	{"redirector.googlevideo.com", "/generate_204"},
}

type siteResult struct {
	host string
	rtt  time.Duration // dial to response headers, the DNS lookup not included
	code int           // HTTP status, 0 when there was no answer
	fail string        // "dns", "connect", "tls", "http" or "timeout"
}

// ok: the site answered and did not turn the exit address away. A 404 is a pass,
// since the check asks for "/" and some services have nothing there.
func (r siteResult) ok() bool {
	switch r.code {
	case 0, http.StatusForbidden, http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons:
		return false
	}
	return r.code < http.StatusInternalServerError
}

type resolveFunc func(ctx context.Context, target string) (string, error)

// checkSite asks for one page. dial and resolve go through the tunnel; roots is
// nil for the system store and is set only by the tests.
func checkSite(ctx context.Context, dial dialFunc, resolve resolveFunc, roots *x509.CertPool, t siteTarget, timeout time.Duration) siteResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := siteResult{host: t.host}
	failed := func(stage string) siteResult {
		if ctx.Err() != nil {
			stage = "timeout"
		}
		res.fail = stage
		return res
	}

	target := t.host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}
	addr, err := resolve(ctx, target)
	if err != nil {
		return failed("dns")
	}

	start := time.Now()
	stage := "connect"
	var mu sync.Mutex
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := dial(ctx, addr)
			if err == nil {
				mu.Lock()
				stage = "http"
				mu.Unlock()
			}
			return conn, err
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// A redirect is an answer already; following it would test another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+t.host+t.path, nil)
	if err != nil {
		return failed("http")
	}
	req.Header.Set("User-Agent", siteUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		mu.Lock()
		s := stage
		mu.Unlock()
		var certErr *tls.CertificateVerificationError
		var recErr tls.RecordHeaderError
		if errors.As(err, &certErr) || errors.As(err, &recErr) {
			s = "tls"
		}
		return failed(s)
	}
	res.rtt = time.Since(start)
	res.code = resp.StatusCode
	_, _ = io.CopyN(io.Discard, resp.Body, 1024)
	resp.Body.Close()
	return res
}

func checkSites(ctx context.Context, dial dialFunc, resolve resolveFunc, roots *x509.CertPool, targets []siteTarget, timeout time.Duration) []siteResult {
	out := make([]siteResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t siteTarget) {
			defer wg.Done()
			out[i] = checkSite(ctx, dial, resolve, roots, t, max(timeout, siteMinTimeout))
		}(i, t)
	}
	wg.Wait()
	return out
}

func allSitesOK(rs []siteResult) bool {
	for _, r := range rs {
		if !r.ok() {
			return false
		}
	}
	return len(rs) > 0
}

// checkSites fills the YouTube and -site results over the tunnel that is up.
func (r *endpointResult) checkSites(ctx context.Context, s *ipStack, opts options, timeout time.Duration) {
	var targets []siteTarget
	if opts.youtube {
		targets = append(targets, youtubeTargets...)
	}
	n := len(targets)
	for _, h := range opts.sites {
		targets = append(targets, siteTarget{h, "/"})
	}
	res := checkSites(ctx, func(ctx context.Context, addr string) (net.Conn, error) {
		return s.tnet.DialContext(ctx, "tcp", addr)
	}, func(ctx context.Context, target string) (string, error) {
		return resolveInTunnel(ctx, s.tnet, target)
	}, nil, targets, timeout)
	r.youtube, r.sites = res[:n:n], res[n:]
}

// sitesPassed is the ranking key: YouTube counts as one, each -site as one.
func (r endpointResult) sitesPassed() int {
	n := 0
	if allSitesOK(r.youtube) {
		n++
	}
	for _, s := range r.sites {
		if s.ok() {
			n++
		}
	}
	return n
}

// parseSites reads the -site list: up to siteMax names, each with an optional
// port. Duplicates are dropped.
func parseSites(spec string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' }) {
		s := strings.ToLower(f)
		if !validSite(s) {
			return nil, fmt.Errorf("-site %q: want a domain name, like example.com or example.com:8443", f)
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) > siteMax {
		return nil, fmt.Errorf("-site takes at most %d names, got %d", siteMax, len(out))
	}
	return out, nil
}

func validSite(s string) bool {
	host := s
	if h, port, err := net.SplitHostPort(s); err == nil {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
		host = h
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Is4()
	}
	if len(host) > siteMaxHostLen || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}
