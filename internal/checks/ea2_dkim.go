package checks

import (
	"context"
	"fmt"
	"strings"
)

// EA2DKIM probes common DKIM selectors for <selector>._domainkey.<domain>.
type EA2DKIM struct{}

// ID implements Check.
func (c *EA2DKIM) ID() string { return "EA2" }

// Name implements Check.
func (c *EA2DKIM) Name() string { return "DKIM selector discovery" }

// Run implements Check.
func (c *EA2DKIM) Run(ctx context.Context, probe *Context) []Finding {
	selectors := probe.DKIMSelectors
	if len(selectors) == 0 {
		selectors = DefaultDKIMSelectors
	}
	var hits []string
	var weak []string

	for _, sel := range selectors {
		name := sel + "._domainkey." + probe.Domain
		txts, err := probe.DNS.LookupTXT(ctx, name)
		if err != nil {
			continue
		}
		joined := strings.TrimSpace(strings.Join(txts, ""))
		if !strings.Contains(strings.ToLower(joined), "v=dkim1") &&
			!strings.Contains(strings.ToLower(joined), "k=") &&
			!strings.Contains(strings.ToLower(joined), "p=") {
			continue
		}
		hits = append(hits, sel)

		// Empty p= means the key has been revoked.
		if strings.Contains(strings.ToLower(joined), "p=;") ||
			strings.Contains(strings.ToLower(joined), "p= ") ||
			strings.HasSuffix(strings.TrimSpace(strings.ToLower(joined)), "p=") {
			weak = append(weak, fmt.Sprintf("%s: key revoked (empty p=)", sel))
		}
		// Test mode signal.
		if strings.Contains(strings.ToLower(joined), "t=y") {
			weak = append(weak, fmt.Sprintf("%s: testing mode (t=y)", sel))
		}
	}

	if len(hits) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"no DKIM records at common selectors",
			"Tried: "+strings.Join(selectors, ", "),
			"",
			"Publish DKIM at the selector your ESP gives you (e.g. google._domainkey for Google Workspace, selector1/selector2._domainkey for Microsoft 365). If you already publish at a custom selector, re-run with --dkim-selectors.",
		)}
	}

	var findings []Finding
	findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
		fmt.Sprintf("DKIM keys found at selector(s): %s", strings.Join(hits, ", ")),
		"",
		"",
		"",
	))
	for _, w := range weak {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"DKIM key issue: "+w,
			"",
			"",
			"If the selector is no longer in use, remove the record. If it is in use, publish a fresh key and drop test-mode (t=y).",
		))
	}
	return findings
}
