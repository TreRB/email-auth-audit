package checks

import (
	"context"
	"testing"
)

func TestEA10BulkSender(t *testing.T) {
	t.Run("pass-all-reqs", func(t *testing.T) {
		probe, dns, _ := newProbe("example.com")
		dns.SetTXT("example.com", "v=spf1 -all")
		dns.SetTXT("google._domainkey.example.com", "v=DKIM1; p=ABC")
		dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=quarantine; rua=mailto:r@x")
		fs := (&EA10BulkSender{}).Run(context.Background(), probe)
		if fs[0].Status != StatusPass {
			t.Fatalf("want PASS: %+v", fs)
		}
	})
	t.Run("fail-dmarc-none", func(t *testing.T) {
		probe, dns, _ := newProbe("example.com")
		dns.SetTXT("example.com", "v=spf1 -all")
		dns.SetTXT("google._domainkey.example.com", "v=DKIM1; p=ABC")
		dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=none")
		fs := (&EA10BulkSender{}).Run(context.Background(), probe)
		if fs[0].Status != StatusFail {
			t.Fatalf("want FAIL for p=none: %+v", fs)
		}
	})
	t.Run("fail-no-dkim", func(t *testing.T) {
		probe, dns, _ := newProbe("example.com")
		dns.SetTXT("example.com", "v=spf1 -all")
		dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=reject")
		fs := (&EA10BulkSender{}).Run(context.Background(), probe)
		if fs[0].Status != StatusFail {
			t.Fatalf("want FAIL for missing DKIM: %+v", fs)
		}
	})
}
