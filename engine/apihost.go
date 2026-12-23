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
	// One address of apiHostDevices gets this long to accept the connection.
	apiPinnedDialTimeout = 2 * time.Second
	// Both IPv4 addresses, DNS and the TLS handshake have to fit.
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
	devices.DialContext = pinnedDial(devices.DialContext, apiHostDevices, apiDevicesAddrs)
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

// pinnedDial tries the known addresses of host first and its DNS name last.
// Other hosts are dialed as usual.
func pinnedDial(dial apiDialFunc, host string, addrs []string) apiDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, port, err := net.SplitHostPort(addr)
		if err != nil || name != host {
			return dial(ctx, network, addr)
		}
		var errs []error
		for _, ip := range addrs {
			dctx, cancel := context.WithTimeout(ctx, apiPinnedDialTimeout)
			c, err := dial(dctx, network, net.JoinHostPort(ip, port))
			cancel()
			if err == nil {
				return c, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				return nil, errors.Join(errs...)
			}
		}
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, errors.Join(append(errs, err)...)
		}
		return c, nil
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
