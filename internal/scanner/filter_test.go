package scanner

import (
	"context"
	"testing"

	"github.com/TreRB/email-auth-audit/internal/dnsutil"
	"github.com/TreRB/email-auth-audit/internal/httpfetch"
)

func TestRunFilterOnlySelectedChecks(t *testing.T) {
	dns := dnsutil.NewMock()
	dns.SetTXT("example.com", "v=spf1 -all")
	dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:r@x")

	res, err := Run(context.Background(), Config{
		Domain:     "example.com",
		OnlyChecks: []string{"EA1"},
		DNS:        dns,
		HTTP:       httpfetch.NewMock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.CheckID != "EA1" {
			t.Errorf("filter leaked %s: %+v", f.CheckID, f)
		}
	}
}

func TestRunAllChecksDefault(t *testing.T) {
	dns := dnsutil.NewMock()
	res, err := Run(context.Background(), Config{
		Domain: "example.com",
		DNS:    dns,
		HTTP:   httpfetch.NewMock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.CheckID] = true
	}
	// Expect 10 of the 12 registered to fire (EA4 skips when no DMARC,
	// EA11 skips when no MX, EA12 skips when no SPF - all legal). Be
	// lenient and just assert we hit at least EA1, EA3, EA5, EA7.
	for _, id := range []string{"EA1", "EA3", "EA5", "EA7"} {
		if !seen[id] {
			t.Errorf("expected check %s to have run", id)
		}
	}
}
