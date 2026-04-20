package checks

import (
	"context"
	"testing"
)

func TestEA4DMARCSubdomain(t *testing.T) {
	cases := []struct {
		name string
		rec  string
		want Status
	}{
		{"no-dmarc", "", StatusSkipped},
		{"sp-reject", "v=DMARC1; p=reject; sp=reject", StatusPass},
		{"sp-quarantine", "v=DMARC1; p=reject; sp=quarantine", StatusPass},
		{"sp-none", "v=DMARC1; p=reject; sp=none", StatusWarn},
		{"sp-inherits-none", "v=DMARC1; p=none", StatusWarn},
		{"sp-inherits-reject", "v=DMARC1; p=reject", StatusPass},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.rec != "" {
				dns.SetTXT("_dmarc.example.com", tc.rec)
			}
			fs := (&EA4DMARCSubdomain{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s: %+v", tc.want, fs[0].Status, fs)
			}
		})
	}
}
