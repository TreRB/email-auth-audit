package dnsutil

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// MockResolver is a map-backed Resolver for tests. Use Set* helpers to seed
// responses. All Lookup* methods return a net-style "no such host" error when
// the name is unknown, so tests can exercise the missing-record paths.
type MockResolver struct {
	TXT  map[string][]string
	MX   map[string][]*net.MX
	Host map[string][]string
	Addr map[string][]string
	NS   map[string][]*net.NS

	// Err, if set for a given lookup type + name, is returned verbatim.
	Err map[string]error
}

// NewMock builds an empty MockResolver.
func NewMock() *MockResolver {
	return &MockResolver{
		TXT:  map[string][]string{},
		MX:   map[string][]*net.MX{},
		Host: map[string][]string{},
		Addr: map[string][]string{},
		NS:   map[string][]*net.NS{},
		Err:  map[string]error{},
	}
}

// SetTXT sets TXT records for a name.
func (m *MockResolver) SetTXT(name string, records ...string) {
	m.TXT[strings.ToLower(strings.TrimSuffix(name, "."))] = records
}

// SetMX sets MX records for a name.
func (m *MockResolver) SetMX(name string, mxs ...*net.MX) {
	m.MX[strings.ToLower(strings.TrimSuffix(name, "."))] = mxs
}

// SetHost sets A/AAAA lookup result for host.
func (m *MockResolver) SetHost(host string, addrs ...string) {
	m.Host[strings.ToLower(strings.TrimSuffix(host, "."))] = addrs
}

// SetAddr sets reverse-DNS result for addr.
func (m *MockResolver) SetAddr(addr string, names ...string) {
	m.Addr[addr] = names
}

// SetNS sets NS records for a name.
func (m *MockResolver) SetNS(name string, nss ...*net.NS) {
	m.NS[strings.ToLower(strings.TrimSuffix(name, "."))] = nss
}

// SetErr forces an error for a given "<kind>:<name>" key, e.g. "TXT:example.com".
func (m *MockResolver) SetErr(key string, err error) {
	m.Err[strings.ToLower(key)] = err
}

func (m *MockResolver) key(kind, name string) string {
	return strings.ToLower(kind + ":" + strings.TrimSuffix(name, "."))
}

// LookupTXT implements Resolver.
func (m *MockResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if err, ok := m.Err[m.key("TXT", name)]; ok {
		return nil, err
	}
	if v, ok := m.TXT[strings.ToLower(strings.TrimSuffix(name, "."))]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

// LookupMX implements Resolver.
func (m *MockResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if err, ok := m.Err[m.key("MX", name)]; ok {
		return nil, err
	}
	if v, ok := m.MX[strings.ToLower(strings.TrimSuffix(name, "."))]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

// LookupHost implements Resolver.
func (m *MockResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if err, ok := m.Err[m.key("HOST", host)]; ok {
		return nil, err
	}
	if v, ok := m.Host[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return v, nil
	}
	return nil, notFound(host)
}

// LookupAddr implements Resolver.
func (m *MockResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if err, ok := m.Err[m.key("ADDR", addr)]; ok {
		return nil, err
	}
	if v, ok := m.Addr[addr]; ok {
		return v, nil
	}
	return nil, notFound(addr)
}

// LookupNS implements Resolver.
func (m *MockResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if err, ok := m.Err[m.key("NS", name)]; ok {
		return nil, err
	}
	if v, ok := m.NS[strings.ToLower(strings.TrimSuffix(name, "."))]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

// notFound returns a *net.DNSError mimicking a real "no such host" response.
func notFound(name string) error {
	return &net.DNSError{
		Err:         fmt.Sprintf("no such host"),
		Name:        name,
		IsNotFound:  true,
		IsTemporary: false,
	}
}
