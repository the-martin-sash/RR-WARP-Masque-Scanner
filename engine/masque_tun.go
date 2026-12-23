package main

// MASQUE fork: the "tunnel" command keeps one WARP MASQUE connection up behind a
// kernel TUN device, so the router gets a real interface (netifd's proto
// masque, see /lib/netifd/proto/masque.sh) that podkop or a route can use.
// The scanner's own tunnels run on a userspace stack instead and never touch
// the router's network.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/api"
	"github.com/quic-go/quic-go"
)

const (
	defaultTunDev      = "warp"
	defaultTunEndpoint = "162.159.198.1:443"
	// Over HTTP/2 the .1 addresses do not take MASQUE, the .2 ones do.
	defaultTunEndpointH2 = "162.159.198.2:443,162.159.199.2:443"
	// Daily use, not a probe: a longer idle window than the scanner's 5 s, so a
	// quiet link is not torn down between keepalives.
	tunKeepalive     = 25 * time.Second
	tunIdleTimeout   = 60 * time.Second
	tunDialTimeout   = 15 * time.Second
	tunBackoffMin    = time.Second
	tunBackoffMax    = 30 * time.Second
	tunReadBuf       = 65536
	tunHookTimeout   = 20 * time.Second
	tunMaxIfNameSize = 15
	// After this many failed dials in a row with the post-quantum key
	// exchange, the session falls back to P-256 (the Trames rule): on some
	// mobile networks the two-packet ClientHello never completes.
	tunPQFallbackAfter = 2
)

func runTunnelCmd(ctx context.Context, opts options) error {
	if opts.proto != protoMASQUE && opts.proto != protoMASQUEH2 {
		return fmt.Errorf("-proto must be %s or %s, not %q", protoMASQUE, protoMASQUEH2, opts.proto)
	}
	h2 := opts.proto == protoMASQUEH2
	endpoints, err := tunEndpoints(opts.endpoint, h2)
	if err != nil {
		return err
	}
	if opts.tunDev == "" || len(opts.tunDev) > tunMaxIfNameSize || strings.ContainsAny(opts.tunDev, "/ \t") {
		return fmt.Errorf("-dev %q is not a valid interface name (1-%d characters)", opts.tunDev, tunMaxIfNameSize)
	}
	mtu := opts.mtu
	if mtu == 0 {
		mtu = tunnelMTU
	}
	if mtu < 1280 || mtu > mtuMax {
		return fmt.Errorf("-mtu %d is out of range (1280-%d)", mtu, mtuMax)
	}

	a, err := loadAccount(opts.accountPath)
	if err != nil {
		return fmt.Errorf("no WARP account at %s: register one first", opts.accountPath)
	}
	applyAccount(a)
	if masqueAcct == nil {
		return fmt.Errorf("%s holds no MASQUE device: register the account again", opts.accountPath)
	}
	tlsCfg, err := masqueAcct.tlsConfig()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	dev, err := openTUN(opts.tunDev, mtu)
	if err != nil {
		return fmt.Errorf("create TUN %s: %w", opts.tunDev, err)
	}
	defer dev.Close()
	tunLog("TUN %s created, MTU %d", opts.tunDev, mtu)

	t := &kernelTunnel{dev: dev, tlsCfg: tlsCfg, h2: h2}
	go t.pumpOut()

	hooked := false
	backoff := tunBackoffMin
	mode := "HTTP/3"
	if h2 {
		mode = "HTTP/2"
	}
	// A failed dial moves on to the next endpoint; a connection that worked
	// and then dropped is retried on the same endpoint first, because most
	// drops are a blip on the path rather than a dead endpoint.
	idx := 0
	failsInRow := 0
	for ctx.Err() == nil {
		ep := endpoints[idx]
		tunLog("connecting to %s over %s (SNI %s)", ep, mode, masqueSNI)
		lost, err := t.connect(ctx, ep)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			tunLog("connect to %s failed: %v", ep, err)
			failsInRow++
			if masquePQ && failsInRow >= tunPQFallbackAfter {
				masquePQ = false
				if cfg, cerr := masqueAcct.tlsConfig(); cerr == nil {
					t.tlsCfg = cfg
					tunLog("post-quantum key exchange did not connect %d times - falling back to P-256 for this session", failsInRow)
					// The same endpoint gets the first P-256 try: it may well be
					// alive and only the key exchange stalled.
					if !sleepCtx(ctx, tunBackoffMin) {
						break
					}
					continue
				}
			}
			idx = (idx + 1) % len(endpoints)
			if !sleepCtx(ctx, backoff) {
				break
			}
			backoff = min(backoff*2, tunBackoffMax)
			continue
		}
		kex := "P-256"
		if masquePQ {
			kex = "post-quantum"
		}
		tunLog("Connected to MASQUE server %s (%s key exchange)", ep, kex)
		backoff = tunBackoffMin
		failsInRow = 0
		if !hooked {
			hooked = true
			if err := runTunHook(opts.hook, opts.tunDev, mtu, ep); err != nil {
				tunLog("hook failed: %v", err)
			}
		}
		select {
		case <-ctx.Done():
		case err := <-lost:
			tunLog("connection to %s lost: %v", ep, err)
		}
		t.drop()
		if !sleepCtx(ctx, tunBackoffMin) {
			break
		}
	}
	t.drop()
	tunLog("Closing MASQUE session")
	return nil
}

func tunEndpoints(spec string, h2 bool) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		spec = defaultTunEndpoint
		if h2 {
			spec = defaultTunEndpointH2
		}
	}
	var out []string
	for _, f := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' }) {
		host, port, err := net.SplitHostPort(f)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: want ip:port", f)
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("endpoint %q: want an IP address, not a name", f)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("endpoint %q: bad port", f)
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no endpoint given")
	}
	return out, nil
}

func tunLog(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// runTunHook tells netifd that the interface is up. It runs once, after the
// first successful connection: the TUN device and its addresses outlive every
// reconnect, so there is nothing to redo afterwards.
func runTunHook(path, dev string, mtu int, endpoint string) error {
	if path == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), tunHookTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = append(os.Environ(),
		"STATE=up",
		"DEVICE="+dev,
		"MTU="+strconv.Itoa(mtu),
		"ENDPOINT="+endpoint,
		"IPV4="+masqueAcct.IPv4,
		"IPV6="+masqueAcct.IPv6,
	)
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		tunLog("hook: %s", strings.TrimSpace(string(out)))
	}
	return err
}

// kernelTunnel moves packets between the TUN device and the current CONNECT-IP
// connection. One reader owns the device for the whole run, exactly like the
// scanner's masqueTunnel: a per-connection reader would be left blocked in
// Read after a reconnect.
type kernelTunnel struct {
	dev    io.ReadWriteCloser
	tlsCfg *tls.Config
	h2     bool

	mu      sync.Mutex
	conn    *connectip.Conn
	closeFn func()
}

func (t *kernelTunnel) current() *connectip.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn
}

func (t *kernelTunnel) pumpOut() {
	buf := make([]byte, tunReadBuf)
	for {
		n, err := t.dev.Read(buf)
		if err != nil {
			return
		}
		conn := t.current()
		if conn == nil || n == 0 {
			continue
		}
		icmp, err := conn.WritePacket(buf[:n])
		if err != nil {
			continue
		}
		// The proxy answers an oversized or expired packet with an ICMP error
		// meant for the sender: hand it back through the device.
		if len(icmp) > 0 {
			_, _ = t.dev.Write(icmp)
		}
	}
}

func (t *kernelTunnel) connect(ctx context.Context, endpoint string) (<-chan error, error) {
	var remote net.Addr
	var err error
	if t.h2 {
		remote, err = net.ResolveTCPAddr("tcp", endpoint)
	} else {
		remote, err = net.ResolveUDPAddr("udp", endpoint)
	}
	if err != nil {
		return nil, err
	}
	muteLibLog.Do(func() { log.SetOutput(io.Discard) })

	// Only the dial is bounded: over HTTP/2 the CONNECT-IP stream is a request
	// carried by this context, so cancelling it after the dial would end the
	// tunnel (the scanner's handshake has the same rule).
	connCtx, cancelConn := context.WithCancel(ctx)
	dialTimer := time.AfterFunc(tunDialTimeout, cancelConn)
	udpConn, tr, conn, _, err := api.ConnectTunnel(connCtx, t.tlsCfg,
		&quic.Config{EnableDatagrams: true, KeepAlivePeriod: tunKeepalive,
			HandshakeIdleTimeout: tunDialTimeout, MaxIdleTimeout: tunIdleTimeout},
		masqueConnectURI, remote, t.h2)
	if !dialTimer.Stop() && err == nil {
		err = errors.New("dial timed out")
	}
	if err != nil {
		cancelConn()
		closeMasqueTransport(udpConn, tr, conn)
		return nil, err
	}

	lost := make(chan error, 1)
	go func() {
		buf := make([]byte, tunReadBuf)
		for {
			n, err := conn.ReadPacket(buf, true)
			if err != nil {
				lost <- err
				return
			}
			if _, err := t.dev.Write(buf[:n]); err != nil {
				lost <- fmt.Errorf("write to TUN: %w", err)
				return
			}
		}
	}()

	t.mu.Lock()
	t.conn = conn
	t.closeFn = func() {
		cancelConn()
		closeMasqueTransport(udpConn, tr, conn)
	}
	t.mu.Unlock()
	return lost, nil
}

func (t *kernelTunnel) drop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closeFn != nil {
		t.closeFn()
		t.closeFn = nil
	}
	t.conn = nil
}
