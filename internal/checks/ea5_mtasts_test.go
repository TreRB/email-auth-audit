package checks

import (
	"context"
	"testing"

	"github.com/TreRB/email-auth-audit/internal/httpfetch"
)

func TestEA5MTASTS(t *testing.T) {
	cases := []struct {
		name     string
		txt      []string
		resp     *httpfetch.Response
		fetchErr error
		want     Status
	}{
		{"no-record", nil, nil, nil, StatusWarn},
		{
			name: "enforce",
			txt:  []string{"v=STSv1; id=2026011800Z"},
			resp: &httpfetch.Response{Status: 200, TLS: true, Body: "version: STSv1\nmode: enforce\nmx: aspmx.l.google.com\nmax_age: 86400\n"},
			want: StatusPass,
		},
		{
			name: "testing-mode",
			txt:  []string{"v=STSv1; id=x"},
			resp: &httpfetch.Response{Status: 200, TLS: true, Body: "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 86400\n"},
			want: StatusWarn,
		},
		{
			name:     "policy-missing",
			txt:      []string{"v=STSv1; id=x"},
			fetchErr: errAnyFetch,
			want:     StatusWarn,
		},
		{
			name: "policy-non-tls",
			txt:  []string{"v=STSv1; id=x"},
			resp: &httpfetch.Response{Status: 200, TLS: false, Body: "version: STSv1\nmode: enforce\n"},
			want: StatusFail,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			probe, dns, http := newProbe("example.com")
			if tc.txt != nil {
				dns.SetTXT("_mta-sts.example.com", tc.txt...)
			}
			url := "https://mta-sts.example.com/.well-known/mta-sts.txt"
			if tc.fetchErr != nil {
				http.Errors[url] = tc.fetchErr
			} else if tc.resp != nil {
				http.Responses[url] = tc.resp
			}
			fs := (&EA5MTASTS{}).Run(context.Background(), probe)

			// Status may come in either position; find the "strongest" finding.
			strongest := fs[0].Status
			for _, f := range fs {
				if f.Status > strongest {
					strongest = f.Status
				}
			}
			if strongest != tc.want {
				t.Fatalf("want %s, got %s: %+v", tc.want, strongest, fs)
			}
		})
	}
}

func TestParseMTASTSPolicy(t *testing.T) {
	p := ParseMTASTSPolicy("version: STSv1\nmode: enforce\nmx: a.example.com\nmx: b.example.com\nmax_age: 86400\n")
	if p["mode"] != "enforce" {
		t.Errorf("mode: got %q", p["mode"])
	}
	if p["mx"] != "a.example.com,b.example.com" {
		t.Errorf("mx aggregation wrong: %q", p["mx"])
	}
}

// errAnyFetch is a sentinel for the mock-fetch-error test case.
var errAnyFetch = &fetchErr{msg: "connect refused"}

type fetchErr struct{ msg string }

func (e *fetchErr) Error() string { return e.msg }
