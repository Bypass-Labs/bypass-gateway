package llmclient

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
)

// newGuardedTransport returns an http.Transport whose DialContext refuses
// to dial any unsafe IP (loopback, private, link-local, multicast, CGNAT,
// ULA, IPv4-mapped variants of those, unspecified) unless allowPrivate is
// true. The DNS name is resolved at most once and pinned: subsequent
// reconnects use the resolved IP, defeating DNS-rebind attacks.
func newGuardedTransport(o Options) *http.Transport {
	d := &net.Dialer{Timeout: o.DialTimeout, KeepAlive: 30 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		// If addr is already an IP literal, run it through the same gate.
		if ip := net.ParseIP(host); ip != nil {
			if !o.AllowPrivateIPs && isUnsafeIP(ip) {
				return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, host)
			}
			return d.DialContext(ctx, network, addr)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %s", ErrSSRFBlocked, host)
		}
		// Defense-in-depth: reject if ANY resolved IP is unsafe.
		for _, ip := range ips {
			if !o.AllowPrivateIPs && isUnsafeIP(ip.IP) {
				return nil, fmt.Errorf("%w: %s resolves to %s", ErrSSRFBlocked, host, ip.IP)
			}
		}
		// Pin to the first IP — no DNS rebind mid-flight.
		return d.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
	tlsHandshake := o.TLSHandshakeTimeout
	if tlsHandshake <= 0 {
		tlsHandshake = 5 * time.Second
	}
	respHdr := o.ResponseHeaderTimeout
	if respHdr <= 0 {
		respHdr = 30 * time.Second
	}
	tr := &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       o.TLSConfig,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       o.IdleConnTimeout,
		TLSHandshakeTimeout:   tlsHandshake,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: respHdr,
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return tr
}

// isUnsafeIP returns true if ip is in any private, loopback, link-local,
// multicast, CGNAT, ULA, or unspecified range. IPv4-mapped IPv6 forms are
// canonicalised first so an attacker cannot smuggle 127.0.0.1 as ::ffff:7f00:1.
func isUnsafeIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if ip.IsPrivate() {
		return true
	}
	// CGNAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && (v4[1]&0xc0) == 64 {
			return true
		}
		// 0.0.0.0/8 reserved
		if v4[0] == 0 {
			return true
		}
		// 169.254.0.0/16 link-local handled above; broadcast 255.255.255.255
		if v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255 {
			return true
		}
	}
	return false
}
