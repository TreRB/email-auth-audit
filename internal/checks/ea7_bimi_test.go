package checks

import (
	"context"
	"testing"
)

func TestEA7BIMI(t *testing.T) {
	cases := []struct {
		name string
		txt  []string
		want Status
	}{
		{"no-record", nil, StatusInfo},
		{"logo-plus-vmc", []string{"v=BIMI1; l=https://x/logo.svg; a=https://x/vmc.pem"}, StatusPass},
		{"logo-no-vmc", []string{"v=BIMI1; l=https://x/logo.svg"}, StatusWarn},
		{"no-logo", []string{"v=BIMI1; a=https://x/vmc.pem"}, StatusWarn},
		{"unrelated-txt", []string{"something-else"}, StatusInfo},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.txt != nil {
				dns.SetTXT("default._bimi.example.com", tc.txt...)
			}
			fs := (&EA7BIMI{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s: %+v", tc.want, fs[0].Status, fs)
			}
		})
	}
}
