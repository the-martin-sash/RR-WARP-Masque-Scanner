package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func siteTestServer(t *testing.T, h http.HandlerFunc) (dialFunc, resolveFunc, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	resolve := func(context.Context, string) (string, error) { return srv.Listener.Addr().String(), nil }
	return dial, resolve, roots
}

// The httptest certificate is issued for example.com.
func TestCheckSiteStatusCodes(t *testing.T) {
	for _, c := range []struct {
		code int
		ok   bool
	}{{200, true}, {204, true}, {301, true}, {404, true}, {403, false}, {429, false}, {451, false}, {502, false}} {
		dial, resolve, roots := siteTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "example.com" || r.URL.Path != "/x" {
				t.Errorf("asked for %s%s", r.Host, r.URL.Path)
			}
			w.Header().Set("Location", "https://other.invalid/")
			w.WriteHeader(c.code)
		})
		r := checkSite(context.Background(), dial, resolve, roots, siteTarget{"example.com", "/x"}, 5*time.Second)
		if r.code != c.code || r.ok() != c.ok || r.rtt <= 0 || r.fail != "" {
			t.Errorf("status %d: got %+v ok=%v, want ok=%v", c.code, r, r.ok(), c.ok)
		}
	}
}

func TestCheckSiteFailures(t *testing.T) {
	dial, resolve, roots := siteTestServer(t, func(http.ResponseWriter, *http.Request) {})
	target := siteTarget{"example.com", "/"}
	run := func(d dialFunc, rs resolveFunc, p *x509.CertPool, tg siteTarget) siteResult {
		return checkSite(context.Background(), d, rs, p, tg, 5*time.Second)
	}
	bad := errors.New("no")
	if r := run(dial, func(context.Context, string) (string, error) { return "", bad }, roots, target); r.fail != "dns" || r.ok() {
		t.Errorf("dns failure: %+v", r)
	}
	if r := run(func(context.Context, string) (net.Conn, error) { return nil, bad }, resolve, roots, target); r.fail != "connect" || r.ok() {
		t.Errorf("connect failure: %+v", r)
	}
	// A certificate for another name, and one nobody trusts: a block page.
	if r := run(dial, resolve, roots, siteTarget{"youtube.com", "/"}); r.fail != "tls" || r.ok() {
		t.Errorf("wrong name: %+v", r)
	}
	if r := run(dial, resolve, x509.NewCertPool(), target); r.fail != "tls" || r.ok() {
		t.Errorf("unknown issuer: %+v", r)
	}
}

func TestCheckSiteTimesOutOnSilence(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	r := checkSite(context.Background(), dial,
		func(context.Context, string) (string, error) { return ln.Addr().String(), nil },
		nil, siteTarget{"example.com", "/"}, 300*time.Millisecond)
	if r.fail != "timeout" || r.ok() {
		t.Errorf("silent server: %+v", r)
	}
}

func TestParseSites(t *testing.T) {
	got, err := parseSites("Example.com, a.b.ru:8443 example.com,1.1.1.1")
	if err != nil || strings.Join(got, "|") != "example.com|a.b.ru:8443|1.1.1.1" {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := parseSites(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %v, %v", got, err)
	}
	for _, s := range []string{"https://example.com", "localhost", "a..b", "-a.com", "a.com:0", "a.com:x", "a.com/x", "a.com;id", "a.ru,b.ru,c.ru,d.ru"} {
		if _, err := parseSites(s); err == nil {
			t.Errorf("%q passed", s)
		}
	}
}
