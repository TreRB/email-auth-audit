package checks

import (
	"github.com/TreRB/email-auth-audit/internal/dnsutil"
	"github.com/TreRB/email-auth-audit/internal/httpfetch"
)

// newProbe builds a *Context wired to fresh mock dns+http.
func newProbe(domain string) (*Context, *dnsutil.MockResolver, *httpfetch.MockFetcher) {
	dns := dnsutil.NewMock()
	http := httpfetch.NewMock()
	return &Context{
		Domain: domain,
		DNS:    dns,
		HTTP:   http,
	}, dns, http
}

// firstWith returns the first finding in fs with the given status, or nil.
func firstWith(fs []Finding, s Status) *Finding {
	for i := range fs {
		if fs[i].Status == s {
			return &fs[i]
		}
	}
	return nil
}

// hasStatus returns true if any finding has status s.
func hasStatus(fs []Finding, s Status) bool {
	return firstWith(fs, s) != nil
}
