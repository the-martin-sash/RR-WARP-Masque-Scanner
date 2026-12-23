package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// MASQUE fork: the WARP API answers under two names. Cloudflare's own client
// calls apiHostDevices since 2026.6.0; apiHost is the older name, the one that
// Russian networks block. The same requests go to either.
const apiHostDevices = "api.devices.cloudflare.com"

// Addresses of apiHostDevices as Cloudflare publishes them for firewalls
// (Cloudflare One client docs), so a blocked or forged DNS answer does not
// matter. The certificate is still checked against the name.
var apiDevicesAddrs = []string{
	"162.159.137.105",
	"162.159.138.105",
	"2606:4700:7::a29f:8969",
	"2606:4700:7::a29f:8a69",
}

const (
	// The next address of apiHostDevices is dialed after this long without
	// waiting for the previous one to give up, or at once when that one fails.
	apiPinnedDialStep = 300 * time.Millisecond
	// Every address, DNS and the TLS handshake have to fit.
	apiDevicesReachTimeout = 8 * time.Second
)

type apiDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// apiRoute is one way to reach the API without a proxy or a tunnel.
type apiRoute struct {
	host   string
	client *http.Client
	reach  time.Duration
}

// directAPIRoutes lists the direct ways in the order they are tried.
func directAPIRoutes() []apiRoute {
	devices := regTransport(nil)
	devices.DialContext = pinnedDial(devices.DialContext, apiHostDevices, apiDevicesAddrs, apiPinnedDialStep)
	return []apiRoute{
		{apiHostDevices, &http.Client{
			Timeout:   registerTimeout,
			Transport: apiHostTripper{host: apiHostDevices, rt: devices},
		}, apiDevicesReachTimeout},
		{apiHost, &http.Client{Timeout: registerTimeout, Transport: regTransport(nil)}, apiReachTimeout},
	}
}

// apiHostTripper sends requests made for apiHost to another name of the API.
type apiHostTripper struct {
	host string
	rt   http.RoundTripper
}

func (t apiHostTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != apiHost {
		return t.rt.RoundTrip(req)
	}
	r := req.Clone(req.Context())
	r.URL.Host = t.host
	r.Host = t.host
	return t.rt.RoundTrip(r)
}

// pinnedDial tries the known addresses of host first and its DNS name last,
// each a step after the one before, and takes the first connection made: an
// address that silently drops packets must not use up the time of the rest.
// Other hosts are dialed as usual.
func pinnedDial(dial apiDialFunc, host string, addrs []string, step time.Duration) apiDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, port, err := net.SplitHostPort(addr)
		if err != nil || name != host {
			return dial(ctx, network, addr)
		}
		targets := make([]string, 0, len(addrs)+1)
		for _, ip := range addrs {
			targets = append(targets, net.JoinHostPort(ip, port))
		}
		targets = append(targets, addr)

		type dialed struct {
			conn net.Conn
			err  error
		}
		dctx, cancel := context.WithCancel(ctx)
		defer cancel()
		// Room for every answer, so no dial is left waiting for a reader.
		results := make(chan dialed, len(targets))
		started, pending := 0, 0
		start := func() {
			target := targets[started]
			started++
			pending++
			go func() {
				c, err := dial(dctx, network, target)
				results <- dialed{c, err}
			}()
		}
		// Connections that come in after the first one are not needed.
		closeRest := func(n int) {
			for ; n > 0; n-- {
				if r := <-results; r.conn != nil {
					r.conn.Close()
				}
			}
		}

		start()
		timer := time.NewTimer(step)
		defer timer.Stop()
		var errs []error
		for pending > 0 {
			select {
			case r := <-results:
				pending--
				if r.err == nil {
					go closeRest(pending)
					return r.conn, nil
				}
				errs = append(errs, r.err)
				if started < len(targets) {
					start()
					timer.Reset(step)
				}
			case <-timer.C:
				if started < len(targets) {
					start()
					timer.Reset(step)
				}
			case <-ctx.Done():
				go closeRest(pending)
				return nil, errors.Join(append(errs, ctx.Err())...)
			}
		}
		return nil, errors.Join(errs...)
	}
}

// mintDirect registers over the first route that answers and finishes the
// account. done is false when no route settled it and the caller has to go on
// with the relay or the tunnel. An error is final only from the last route:
// that is the old name answering, as before.
func mintDirect(routes []apiRoute, existing account,
	reachable func(apiRoute) bool,
	mint func(apiRoute, account) (account, error),
) (a account, done bool, err error) {
	partial := false
	for i, r := range routes {
		if !reachable(r) {
			continue
		}
		got, err := mint(r, existing)
		if err == nil {
			if got.Masque != nil {
				return got, true, nil
			}
			// Keep the device that was made; the next name only adds MASQUE.
			existing, partial = got, true
			continue
		}
		if i == len(routes)-1 && !partial {
			return account{}, true, err
		}
	}
	if partial {
		return existing, true, nil
	}
	return account{}, false, nil
}
