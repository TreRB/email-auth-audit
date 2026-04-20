package checks

import (
	"context"
	"strings"
)

// EA6TLSRPT checks for a _smtp._tls.<domain> TLS-RPT record.
type EA6TLSRPT struct{}

// ID implements Check.
func (c *EA6TLSRPT) ID() string { return "EA6" }

// Name implements Check.
func (c *EA6TLSRPT) Name() string { return "TLS-RPT (_smtp._tls)" }

// Run implements Check.
func (c *EA6TLSRPT) Run(ctx context.Context, probe *Context) []Finding {
	name := "_smtp._tls." + probe.Domain
	txts, err := probe.DNS.LookupTXT(ctx, name)
	if err != nil {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			"no TLS-RPT record",
			"Expected TXT at "+name,
			"",
			`Publish TXT `+name+`: "v=TLSRPTv1; rua=mailto:tlsrpt@`+probe.Domain+`"`,
		)}
	}
	for _, t := range txts {
		low := strings.ToLower(strings.TrimSpace(t))
		if strings.HasPrefix(low, "v=tlsrptv1") {
			if !strings.Contains(low, "rua=") {
				return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
					"TLS-RPT record missing rua=",
					"", t,
					"Add rua=mailto:tlsrpt@"+probe.Domain,
				)}
			}
			return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
				"TLS-RPT published",
				"", t, "",
			)}
		}
	}
	return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
		"TXT records at _smtp._tls present but none are TLS-RPT",
		"", strings.Join(txts, " | "),
		`Publish TXT `+name+`: "v=TLSRPTv1; rua=mailto:tlsrpt@`+probe.Domain+`"`,
	)}
}
