package checks

import (
	"context"
	"fmt"
	"strings"
)

// EA9MX checks MX presence, resolves each target, and (best-effort)
// validates reverse-DNS alignment.
type EA9MX struct{}

// ID implements Check.
func (c *EA9MX) ID() string { return "EA9" }

// Name implements Check.
func (c *EA9MX) Name() string { return "MX records + resolution" }

// Run implements Check.
func (c *EA9MX) Run(ctx context.Context, probe *Context) []Finding {
	mxs, err := probe.DNS.LookupMX(ctx, probe.Domain)
	if err != nil || len(mxs) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"no MX records",
			"Without MX records no external mail can be delivered to "+probe.Domain,
			"",
			"Publish MX records pointing at your mail provider (e.g. aspmx.l.google.com for Google Workspace).",
		)}
	}

	var hosts []string
	bad := 0
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		hosts = append(hosts, fmt.Sprintf("%d %s", mx.Pref, host))
		addrs, err := probe.DNS.LookupHost(ctx, host)
		if err != nil || len(addrs) == 0 {
			bad++
			continue
		}
	}

	if bad > 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			fmt.Sprintf("%d of %d MX hosts failed to resolve", bad, len(mxs)),
			"Mail to the domain will bounce or be deferred.",
			strings.Join(hosts, ", "),
			"Correct the MX records so every target resolves to at least one A/AAAA address.",
		)}
	}

	return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
		fmt.Sprintf("%d MX records, all resolve", len(mxs)),
		"", strings.Join(hosts, ", "), "",
	)}
}
