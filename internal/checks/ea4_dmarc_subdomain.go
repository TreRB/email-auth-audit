package checks

import (
	"context"
	"strings"
)

// EA4DMARCSubdomain flags a missing or weak sp= on the DMARC record.
// Sub-domain policy defaults to the apex p= if unset, but publishing an
// explicit sp=reject is defense against attacker-registered subdomain
// spoofing like "invoice.yourcompany.com".
type EA4DMARCSubdomain struct{}

// ID implements Check.
func (c *EA4DMARCSubdomain) ID() string { return "EA4" }

// Name implements Check.
func (c *EA4DMARCSubdomain) Name() string { return "DMARC subdomain policy (sp=)" }

// Run implements Check.
func (c *EA4DMARCSubdomain) Run(ctx context.Context, probe *Context) []Finding {
	rec := LookupDMARC(ctx, probe.DNS, probe.Domain)
	if rec == "" {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusSkipped, SeverityNone,
			"skipped - no DMARC record at apex",
			"EA4 depends on an apex DMARC record; EA3 already flagged the missing record.",
			"", "",
		)}
	}
	tags := ParseDMARC(rec)
	sp := strings.ToLower(tags["sp"])
	p := strings.ToLower(tags["p"])

	// If sp is unset, receivers inherit p. That's still acceptable if p is
	// quarantine or reject.
	effective := sp
	if effective == "" {
		effective = p
	}
	switch effective {
	case "reject":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"subdomain policy resolves to reject",
			"", rec, "",
		)}
	case "quarantine":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"subdomain policy resolves to quarantine",
			"Consider sp=reject to stop all subdomain spoofing.", rec, "",
		)}
	case "none":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"subdomain policy is none - attacker-registered subdomains are not rejected",
			"", rec,
			`Publish "sp=reject" in the apex DMARC record to cover unused subdomains.`,
		)}
	}
	return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
		"could not determine subdomain policy",
		"", rec,
		`Add "sp=reject" to the apex DMARC record.`,
	)}
}
