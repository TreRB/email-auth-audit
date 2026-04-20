package checks

import (
	"context"
	"strings"
	"testing"
)

func TestEA1SPF(t *testing.T) {
	cases := []struct {
		name       string
		txt        []string
		want       Status
		containsOK string
	}{
		{
			name:       "no-spf",
			txt:        nil,
			want:       StatusFail,
			containsOK: "no SPF record",
		},
		{
			name:       "multiple-spf",
			txt:        []string{"v=spf1 -all", "v=spf1 include:_spf.google.com -all"},
			want:       StatusFail,
			containsOK: "exactly one",
		},
		{
			name:       "missing-all",
			txt:        []string{"v=spf1 include:_spf.google.com"},
			want:       StatusWarn,
			containsOK: "no terminating",
		},
		{
			name: "pass",
			txt:  []string{"v=spf1 -all"},
			want: StatusPass,
		},
		{
			name:       "overreach-all",
			txt:        []string{"v=spf1 +all"},
			want:       StatusPass, // terminator present so EA1 passes; EA12 flags +all separately
			containsOK: "SPF published",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.txt != nil {
				dns.SetTXT("example.com", tc.txt...)
			}
			findings := (&EA1SPF{}).Run(context.Background(), probe)
			if len(findings) == 0 {
				t.Fatalf("expected at least one finding")
			}
			got := findings[0].Status
			if got != tc.want {
				t.Fatalf("status: want %s got %s; %+v", tc.want, got, findings)
			}
			if tc.containsOK != "" && !strings.Contains(findings[0].Summary, tc.containsOK) {
				t.Fatalf("summary missing %q; got %q", tc.containsOK, findings[0].Summary)
			}
		})
	}
}

func TestSPFLookupCount(t *testing.T) {
	// Build an include chain that goes over 10.
	probe, dns, _ := newProbe("example.com")
	rec := "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com -all"
	dns.SetTXT("example.com", rec)
	findings := (&EA1SPF{}).Run(context.Background(), probe)
	if findings[0].Status != StatusFail {
		t.Fatalf("want FAIL for 11 lookups, got %s", findings[0].Status)
	}
	if !strings.Contains(findings[0].Summary, "10 DNS-lookup limit") {
		t.Fatalf("want lookup-limit message, got %q", findings[0].Summary)
	}
}

func TestSPFTerminates(t *testing.T) {
	for rec, want := range map[string]bool{
		"v=spf1 -all":                 true,
		"v=spf1 ~all":                 true,
		"v=spf1 +all":                 true,
		"v=spf1 ?all":                 true,
		"v=spf1 redirect=_spf.foo":    true,
		"v=spf1 include:_spf.foo.com": false,
		"v=spf1":                      false,
	} {
		if got := spfTerminates(rec); got != want {
			t.Errorf("spfTerminates(%q) = %v, want %v", rec, got, want)
		}
	}
}
