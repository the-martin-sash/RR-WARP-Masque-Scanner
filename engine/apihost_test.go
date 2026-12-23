package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

type recordTripper struct{ urls, hosts []string }

func (t *recordTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	t.urls = append(t.urls, r.URL.String())
	t.hosts = append(t.hosts, r.Host)
	return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
}

func TestAPIHostTripper(t *testing.T) {
	rec := &recordTripper{}
	c := &http.Client{Transport: apiHostTripper{host: apiHostDevices, rt: rec}}
	for _, u := range []string{"https://" + apiHost + "/v0a4471/reg/abc?x=1", "https://example.com/y"} {
		req, _ := http.NewRequest(http.MethodPatch, u, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if req.URL.String() != u {
			t.Errorf("the caller's request was changed to %s", req.URL)
		}
	}
	if want := []string{"https://" + apiHostDevices + "/v0a4471/reg/abc?x=1", "https://example.com/y"}; !reflect.DeepEqual(rec.urls, want) {
		t.Errorf("urls = %q, want %q", rec.urls, want)
	}
	if want := []string{apiHostDevices, "example.com"}; !reflect.DeepEqual(rec.hosts, want) {
		t.Errorf("hosts = %q, want %q", rec.hosts, want)
	}
}

func TestPinnedDial(t *testing.T) {
	addrs := []string{"192.0.2.1", "2001:db8::1"}
	cases := []struct {
		name, addr, works string
		want              []string
	}{
		{"first address", "h.test:443", "192.0.2.1:443", []string{"192.0.2.1:443"}},
		{"second address", "h.test:443", "[2001:db8::1]:443", []string{"192.0.2.1:443", "[2001:db8::1]:443"}},
		{"DNS last", "h.test:443", "h.test:443", []string{"192.0.2.1:443", "[2001:db8::1]:443", "h.test:443"}},
		{"nothing", "h.test:443", "", []string{"192.0.2.1:443", "[2001:db8::1]:443", "h.test:443"}},
		{"another host", "other.test:443", "other.test:443", []string{"other.test:443"}},
	}
	for _, tc := range cases {
		var got []string
		dial := pinnedDial(func(_ context.Context, _, addr string) (net.Conn, error) {
			got = append(got, addr)
			if addr != tc.works {
				return nil, errors.New("blocked")
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}, "h.test", addrs, time.Minute)
		c, err := dial(context.Background(), "tcp", tc.addr)
		if (err == nil) != (tc.works != "") {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if c != nil {
			c.Close()
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: dialed %q, want %q", tc.name, got, tc.want)
		}
	}
}

type countedConn struct {
	net.Conn
	open *atomic.Int32
}

func (c countedConn) Close() error { c.open.Add(-1); return c.Conn.Close() }

// Addresses that drop packets in silence must not keep DNS from its turn.
func TestPinnedDialSilentAddresses(t *testing.T) {
	addrs := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}
	silent := func(works string) apiDialFunc {
		return func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == works {
				a, _ := net.Pipe()
				return a, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := pinnedDial(silent("h.test:443"), "h.test", addrs, 10*time.Millisecond)(ctx, "tcp", "h.test:443")
	if err != nil {
		t.Fatalf("DNS never got its turn: %v", err)
	}
	c.Close()

	short, cancelShort := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelShort()
	if _, err := pinnedDial(silent(""), "h.test", addrs, 10*time.Millisecond)(short, "tcp", "h.test:443"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("all silent: err = %v", err)
	}
}

func TestPinnedDialClosesSpareConnections(t *testing.T) {
	var open, dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		time.Sleep(50 * time.Millisecond) // slower than the step: several are under way
		a, _ := net.Pipe()
		open.Add(1)
		return countedConn{a, &open}, nil
	}
	if _, err := pinnedDial(dial, "h.test", []string{"192.0.2.1", "192.0.2.2"}, 5*time.Millisecond)(context.Background(), "tcp", "h.test:443"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100 && open.Load() != 1; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if open.Load() != 1 || dials.Load() < 2 {
		t.Errorf("%d connections open after %d dials, want 1 open", open.Load(), dials.Load())
	}
}

// An account without its MASQUE device is not finished: the next name of the
// API gets a try, and what the first one gave is not thrown away.
func TestMintDirect(t *testing.T) {
	errDown := errors.New("down")
	full := account{ID: "full", Masque: &masqueAccount{ID: "m"}}
	part := account{ID: "part"}
	type step struct {
		reachable bool
		a         account
		err       error
	}
	cases := []struct {
		name   string
		steps  []step
		wantID string
		done   bool
		err    error
	}{
		{"new name", []step{{true, full, nil}, {true, part, nil}}, "full", true, nil},
		{"new name blocked", []step{{false, account{}, nil}, {true, full, nil}}, "full", true, nil},
		{"new name refuses", []step{{true, account{}, errDown}, {true, full, nil}}, "full", true, nil},
		{"both refuse", []step{{true, account{}, errDown}, {true, account{}, errDown}}, "", true, errDown},
		{"new refuses, old blocked", []step{{true, account{}, errDown}, {false, account{}, nil}}, "", false, nil},
		{"partial, old blocked", []step{{true, part, nil}, {false, account{}, nil}}, "part", true, nil},
		{"both blocked", []step{{false, account{}, nil}, {false, account{}, nil}}, "", false, nil},
	}
	for _, tc := range cases {
		i := -1
		routes := make([]apiRoute, len(tc.steps))
		a, done, err := mintDirect(routes, account{},
			func(apiRoute) bool { i++; return tc.steps[i].reachable },
			func(apiRoute, account) (account, error) { return tc.steps[i].a, tc.steps[i].err })
		if a.ID != tc.wantID || done != tc.done || !errors.Is(err, tc.err) {
			t.Errorf("%s: got %q, %v, %v", tc.name, a.ID, done, err)
		}
	}
}
