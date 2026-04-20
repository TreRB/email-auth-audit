package checks

import (
	"context"
	"net"
	"testing"
)

func TestEA9MX(t *testing.T) {
	cases := []struct {
		name  string
		mxs   []*net.MX
		hosts map[string][]string
		want  Status
	}{
		{"no-mx", nil, nil, StatusFail},
		{
			name:  "resolved",
			mxs:   []*net.MX{{Host: "mx1.example.com.", Pref: 10}},
			hosts: map[string][]string{"mx1.example.com": {"192.0.2.1"}},
			want:  StatusPass,
		},
		{
			name:  "dangling",
			mxs:   []*net.MX{{Host: "dead.example.com.", Pref: 10}},
			hosts: nil,
			want:  StatusFail,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, _ := newProbe("example.com")
			if tc.mxs != nil {
				dns.SetMX("example.com", tc.mxs...)
			}
			for h, addrs := range tc.hosts {
				dns.SetHost(h, addrs...)
			}
			fs := (&EA9MX{}).Run(context.Background(), probe)
			if fs[0].Status != tc.want {
				t.Fatalf("want %s got %s: %+v", tc.want, fs[0].Status, fs)
			}
		})
	}
}
