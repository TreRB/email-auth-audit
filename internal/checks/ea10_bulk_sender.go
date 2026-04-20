package checks

import (
	"context"
	"strings"
)

// EA10BulkSender checks the DNS-observable Gmail + Outlook 2024 bulk-sender
// requirements:
//
//   - Valid SPF publishing for the sending domain
//   - Valid DKIM at ≥1 selector
//   - DMARC with p=quarantine or p=reject
//
// One-click unsubscribe and message-header conformance are out of scope
// for a DNS-only tool.
type EA10BulkSender struct{}

// ID implements Check.
func (c *EA10BulkSender) ID() string { return "EA10" }

// Name implements Check.
func (c *EA10BulkSender) Name() string { return "Gmail / Outlook 2024 bulk-sender DNS compliance" }

// Run implements Check.
func (c *EA10BulkSender) Run(ctx context.Context, probe *Context) []Finding {
	var misses []string

	// SPF.
	spf := LookupSPF(ctx, probe.DNS, probe.Domain)
	if len(spf) == 0 {
		misses = append(misses, "SPF missing")
	}

	// DKIM - any of the default selectors counts as present.
	selectors := probe.DKIMSelectors
	if len(selectors) == 0 {
		selectors = DefaultDKIMSelectors
	}
	foundDKIM := false
	for _, sel := range selectors {
		txts, err := probe.DNS.LookupTXT(ctx, sel+"._domainkey."+probe.Domain)
		if err != nil {
			continue
		}
		joined := strings.ToLower(strings.Join(txts, ""))
		if strings.Contains(joined, "v=dkim1") || strings.Contains(joined, "p=") {
			foundDKIM = true
			break
		}
	}
	if !foundDKIM {
		misses = append(misses, "DKIM missing at all tried selectors")
	}

	// DMARC with enforcement.
	dmarc := LookupDMARC(ctx, probe.DNS, probe.Domain)
	if dmarc == "" {
		misses = append(misses, "DMARC missing")
	} else {
		p := strings.ToLower(ParseDMARC(dmarc)["p"])
		if p != "quarantine" && p != "reject" {
			misses = append(misses, "DMARC p="+p+" (bulk senders require quarantine or reject)")
		}
	}

	if len(misses) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"Gmail + Outlook 2024 DNS requirements met",
			"SPF, DKIM, DMARC (p>=quarantine) all present. Confirm the non-DNS requirements (one-click List-Unsubscribe header, <0.3% spam complaint rate) manually.",
			"", "",
		)}
	}
	return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
		"Gmail + Outlook 2024 requirements NOT met: "+strings.Join(misses, "; "),
		"From 2024 Gmail and Microsoft require these DNS records for bulk senders (>5K messages/day). Mail will be rate-limited or rejected.",
		"",
		"Fix each listed issue, then reach p=quarantine (at minimum) on DMARC.",
	)}
}
