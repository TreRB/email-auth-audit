// Package dnsutil wraps net.Resolver so every check can share a single
// resolver and tests can substitute a mock.
package dnsutil

import (
	"context"
	"net"
	"strings"
	"time"
)

// Resolver is the small subset of net.Resolver that the checks actually use.
// Tests implement this with a MockResolver.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// NetResolver wraps *net.Resolver with an optional custom DNS server.
type NetResolver struct {
	r *net.Resolver
}

// New builds a NetResolver. If dnsServer is non-empty it is used as a forced
// upstream (UDP 53 unless a :port is present). Otherwise the system resolver
// is used.
func New(dnsServer string, timeout time.Duration) *NetResolver {
	if dnsServer == "" {
		return &NetResolver{r: net.DefaultResolver}
	}
	addr := dnsServer
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "53")
	}
	d := &net.Dialer{Timeout: timeout}
	return &NetResolver{r: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
	}}
}

// LookupTXT implements Resolver.
func (n *NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return n.r.LookupTXT(ctx, name)
}

// LookupMX implements Resolver.
func (n *NetResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return n.r.LookupMX(ctx, name)
}

// LookupHost implements Resolver.
func (n *NetResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return n.r.LookupHost(ctx, host)
}

// LookupAddr implements Resolver.
func (n *NetResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return n.r.LookupAddr(ctx, addr)
}

// LookupNS implements Resolver.
func (n *NetResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return n.r.LookupNS(ctx, name)
}
