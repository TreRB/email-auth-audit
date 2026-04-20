package checks

import (
	"context"
	"testing"
)

func TestEA3DMARC(t *testing.T) {
	cases := []struct {
		name string
		txt  []string
		want Status
	}{
		{"no-dmarc", nil, StatusFail},
		{"p-none", []string{"v=DMARC1; p=none; rua=mailto:r@x"}, StatusWarn},
		{"p-quarantine", []string{"v=DMARC1; p=quarantine; rua=mailto:r@x"}, StatusPass},
		{"p-reject", []string{"v=DMARC1; p=reject; rua=mailto:r@x"}, StatusPass},
		{"missing-p", []string{"v=DMARC1; rua=mailto:r@x"}, StatusFail},
		{"weird-p", []string{"v=DMARC1; p=blackhole"}, StatusFail},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.txt != nil {
				dns.SetTXT("_dmarc.example.com", tc.txt...)
			}
			fs := (&EA3DMARC{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s: %+v", tc.want, fs[0].Status, fs)
			}
		})
	}
}

func TestEA3DMARCWarnsOnMissingRUA(t *testing.T) {
	probe, dns, _ := newProbe("example.com")
	dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=reject")
	fs := (&EA3DMARC{}).Run(context.Background(), probe)
	if !hasStatus(fs, StatusWarn) {
		t.Fatalf("want WARN for missing rua=, got %+v", fs)
	}
}

func TestEA3DMARCWarnsOnLowPct(t *testing.T) {
	probe, dns, _ := newProbe("example.com")
	dns.SetTXT("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:r@x; pct=50")
	fs := (&EA3DMARC{}).Run(context.Background(), probe)
	if !hasStatus(fs, StatusWarn) {
		t.Fatalf("want WARN for pct=50, got %+v", fs)
	}
}

func TestParseDMARC(t *testing.T) {
	m := ParseDMARC("v=DMARC1; p=quarantine; sp=reject; rua=mailto:r@x; adkim=s")
	for k, v := range map[string]string{
		"v":     "DMARC1",
		"p":     "quarantine",
		"sp":    "reject",
		"rua":   "mailto:r@x",
		"adkim": "s",
	} {
		if m[k] != v {
			t.Errorf("tag %q: want %q got %q", k, v, m[k])
		}
	}
}
