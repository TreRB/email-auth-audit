package checks

import (
	"context"
	"strings"
)

// EA7BIMI checks for a BIMI record at default._bimi.<domain> and flags
// whether a VMC authority evidence (a=) is present.
type EA7BIMI struct{}

// ID implements Check.
func (c *EA7BIMI) ID() string { return "EA7" }

// Name implements Check.
func (c *EA7BIMI) Name() string { return "BIMI + VMC signal" }

// Run implements Check.
func (c *EA7BIMI) Run(ctx context.Context, probe *Context) []Finding {
	name := "default._bimi." + probe.Domain
	txts, err := probe.DNS.LookupTXT(ctx, name)
	if err != nil {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusInfo, SeverityNone,
			"no BIMI record (optional)",
			"BIMI is optional but improves brand recognition in inboxes that support it (Gmail, Apple Mail, Yahoo).",
			"",
			`If you want the brand logo to appear in supported clients, publish TXT `+name+`: "v=BIMI1; l=https://.../logo.svg; a=https://.../vmc.pem"`,
		)}
	}
	for _, t := range txts {
		low := strings.ToLower(strings.TrimSpace(t))
		if !strings.HasPrefix(low, "v=bimi1") {
			continue
		}
		hasLogo := strings.Contains(low, "l=https://")
		hasVMC := strings.Contains(low, "a=https://")
		switch {
		case hasLogo && hasVMC:
			return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
				"BIMI published with logo and VMC",
				"", t, "",
			)}
		case hasLogo:
			return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
				"BIMI published without a VMC (Gmail/Apple Mail will not render logo)",
				"Gmail + Apple Mail require a VMC or CMC for the logo to display.",
				t,
				"Obtain a Verified Mark Certificate from DigiCert or Entrust and publish via a=.",
			)}
		default:
			return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
				"BIMI record missing l= logo URL",
				"", t,
				"Publish a l=https:// URL pointing to an SVG Tiny 1.2 logo.",
			)}
		}
	}
	return []Finding{NewFinding(c.ID(), c.Name(), StatusInfo, SeverityNone,
		"TXT at "+name+" present but not a BIMI record",
		"", strings.Join(txts, " | "), "",
	)}
}
