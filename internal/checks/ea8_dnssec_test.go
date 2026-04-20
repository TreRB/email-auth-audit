package checks

import (
	"context"
	"net"
	"testing"
)

func TestEA8DNSSEC(t *testing.T) {
	probe, dns, _ := newProbe("example.com")
	dns.SetNS("example.com", &net.NS{Host: "ns1.example.com."})
	fs := (&EA8DNSSEC{}).Run(context.Background(), probe)
	if fs[0].Status != StatusInfo {
		t.Fatalf("with NS set want INFO, got %s: %+v", fs[0].Status, fs)
	}
}

func TestEA8DNSSECNoNS(t *testing.T) {
	probe, _, _ := newProbe("no-ns-domain.test")
	fs := (&EA8DNSSEC{}).Run(context.Background(), probe)
	if fs[0].Status != StatusWarn {
		t.Fatalf("without NS want WARN, got %s", fs[0].Status)
	}
}
