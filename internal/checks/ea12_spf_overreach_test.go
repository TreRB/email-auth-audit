package checks

import (
	"context"
	"testing"
)

func TestEA12SPFOverreach(t *testing.T) {
	cases := []struct {
		name string
		rec  string
		want Status
	}{
		{"no-spf", "", StatusSkipped},
		{"plus-all", "v=spf1 +all", StatusFail},
		{"question-all", "v=spf1 ?all", StatusWarn},
		{"bare-all", "v=spf1 all", StatusWarn},
		{"dash-all", "v=spf1 -all", StatusPass},
		{"tilde-all", "v=spf1 ~all", StatusPass},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.rec != "" {
				dns.SetTXT("example.com", tc.rec)
			}
			fs := (&EA12SPFOverreach{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s: %+v", tc.want, fs[0].Status, fs)
			}
		})
	}
}
