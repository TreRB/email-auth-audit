package checks

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestEA11OpenRelay(t *testing.T) {
	// Install a stub dialer for the duration of the test.
	old := dialSMTP
	defer func() { dialSMTP = old }()
	dialSMTP = func(_ context.Context, host string, _ time.Duration) (string, error) {
		return "220 " + host + " ESMTP ready", nil
	}

	t.Run("no-mx-skipped", func(t *testing.T) {
		probe, _, _ := newProbe("nohost.test")
		fs := (&EA11OpenRelay{}).Run(context.Background(), probe)
		if fs[0].Status != StatusSkipped {
			t.Fatalf("want SKIP: %+v", fs)
		}
	})

	t.Run("banner-reported", func(t *testing.T) {
		probe, dns, _ := newProbe("example.com")
		dns.SetMX("example.com", &net.MX{Host: "mx1.example.com.", Pref: 10})
		fs := (&EA11OpenRelay{}).Run(context.Background(), probe)
		if len(fs) == 0 {
			t.Fatalf("expected at least 1 finding")
		}
		if fs[0].Status != StatusInfo {
			t.Fatalf("want INFO, got %s: %+v", fs[0].Status, fs)
		}
	})
}
