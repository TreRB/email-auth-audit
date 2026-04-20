package checks

import (
	"context"
	"testing"
)

func TestEA6TLSRPT(t *testing.T) {
	cases := []struct {
		name string
		txt  []string
		want Status
	}{
		{"no-record", nil, StatusWarn},
		{"good", []string{"v=TLSRPTv1; rua=mailto:tls@example.com"}, StatusPass},
		{"missing-rua", []string{"v=TLSRPTv1;"}, StatusWarn},
		{"wrong-version", []string{"v=TLSRPTv2; rua=mailto:x@y"}, StatusWarn},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.txt != nil {
				dns.SetTXT("_smtp._tls.example.com", tc.txt...)
			}
			fs := (&EA6TLSRPT{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s", tc.want, fs[0].Status)
			}
		})
	}
}
