package checks

import (
	"context"
	"testing"
)

func TestEA2DKIM(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(probe *Context, dns interface{ SetTXT(string, ...string) })
		want   Status
	}{
		{
			name:   "no-selectors-found",
			setup:  func(_ *Context, _ interface{ SetTXT(string, ...string) }) {},
			want:   StatusWarn,
		},
		{
			name: "google-selector-published",
			setup: func(_ *Context, dns interface{ SetTXT(string, ...string) }) {
				dns.SetTXT("google._domainkey.example.com", "v=DKIM1; k=rsa; p=MIIBIjAN...")
			},
			want: StatusPass,
		},
		{
			name: "revoked-selector",
			setup: func(_ *Context, dns interface{ SetTXT(string, ...string) }) {
				dns.SetTXT("default._domainkey.example.com", "v=DKIM1; k=rsa; p=")
			},
			want: StatusPass, // PASS on main finding, WARN as additional
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			tc.setup(probe, dns)
			findings := (&EA2DKIM{}).Run(context.Background(), probe)
			if len(findings) == 0 {
				t.Fatalf("no findings")
			}
			if findings[0].Status != tc.want {
				t.Fatalf("want %s, got %s (%+v)", tc.want, findings[0].Status, findings)
			}
			if tc.name == "revoked-selector" {
				// Expect at least one WARN in the list.
				if !hasStatus(findings, StatusWarn) {
					t.Fatalf("want a WARN for revoked key, got %+v", findings)
				}
			}
		})
	}
}

func TestEA2DKIMUserSelectorOverride(t *testing.T) {
	probe, dns, _ := newProbe("example.com")
	probe.DKIMSelectors = []string{"mycustom"}
	dns.SetTXT("mycustom._domainkey.example.com", "v=DKIM1; p=ABC")
	findings := (&EA2DKIM{}).Run(context.Background(), probe)
	if findings[0].Status != StatusPass {
		t.Fatalf("want PASS, got %+v", findings)
	}
}
