package scanner

import (
	"context"
	"net"
	"testing"

	"github.com/TreRB/email-auth-audit/internal/checks"
	"github.com/TreRB/email-auth-audit/internal/dnsutil"
	"github.com/TreRB/email-auth-audit/internal/httpfetch"
)

func TestRunSmoke(t *testing.T) {
	dns := dnsutil.NewMock()
	// Good posture: SPF with -all, DMARC reject, MX set.
	dns.SetTXT("example.com", "v=spf1 include:_spf.google.com -all")
	dns.SetTXT("_spf.google.com", "v=spf1 -all")
	dns.SetTXT("google._domainkey.example.com", "v=DKIM1; k=rsa; p=ABC")
	dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=reject; sp=reject; rua=mailto:r@example.com")
	dns.SetNS("example.com", &net.NS{Host: "ns1.example.com."})
	dns.SetMX("example.com", &net.MX{Host: "mx1.example.com.", Pref: 10})
	dns.SetHost("mx1.example.com", "192.0.2.1")

	res, err := Run(context.Background(), Config{
		Domain:  "example.com",
		DNS:     dns,
		HTTP:    httpfetch.NewMock(),
		Version: "test",
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("no findings produced")
	}
	// Grade for mostly-good domain should be B or A.
	if res.Grade != "A" && res.Grade != "B" {
		t.Fatalf("want grade A or B for healthy domain, got %s", res.Grade)
	}
}

func TestRunBadDomain(t *testing.T) {
	_, err := Run(context.Background(), Config{Domain: ""})
	if err == nil {
		t.Fatalf("empty domain must error")
	}
	_, err = Run(context.Background(), Config{Domain: "host.com:25"})
	if err == nil {
		t.Fatalf("domain with port must error")
	}
}

func TestComputeGrade(t *testing.T) {
	mk := func(status checks.Status, sev checks.Severity) checks.Finding {
		return checks.NewFinding("EA1", "test", status, sev, "x", "", "", "")
	}
	cases := []struct {
		name string
		fs   []checks.Finding
		want string
	}{
		{"all-pass", []checks.Finding{mk(checks.StatusPass, checks.SeverityNone)}, "A"},
		{"one-warn", []checks.Finding{mk(checks.StatusWarn, checks.SeverityLow)}, "B"},
		{"many-warns", []checks.Finding{
			mk(checks.StatusWarn, checks.SeverityLow),
			mk(checks.StatusWarn, checks.SeverityLow),
			mk(checks.StatusWarn, checks.SeverityLow),
		}, "C"},
		{"one-high-fail", []checks.Finding{mk(checks.StatusFail, checks.SeverityHigh)}, "D"},
		{"two-high-fail", []checks.Finding{
			mk(checks.StatusFail, checks.SeverityHigh),
			mk(checks.StatusFail, checks.SeverityHigh),
		}, "F"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if got := ComputeGrade(tc.fs); got != tc.want {
				t.Errorf("want %s got %s", tc.want, got)
			}
		})
	}
}
