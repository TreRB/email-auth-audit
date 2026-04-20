package checks

import (
	"context"
	"fmt"
	"strings"
)

// EA3DMARC checks presence, policy, and rua/ruf reporting addresses.
type EA3DMARC struct{}

// ID implements Check.
func (c *EA3DMARC) ID() string { return "EA3" }

// Name implements Check.
func (c *EA3DMARC) Name() string { return "DMARC presence + policy" }

// Run implements Check.
func (c *EA3DMARC) Run(ctx context.Context, probe *Context) []Finding {
	rec := LookupDMARC(ctx, probe.DNS, probe.Domain)
	if rec == "" {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"no DMARC record",
			"No TXT record found at _dmarc."+probe.Domain,
			"",
			`Publish TXT _dmarc.`+probe.Domain+`: "v=DMARC1; p=quarantine; rua=mailto:postmaster@`+probe.Domain+`; fo=1; adkim=s; aspf=s". Start at p=none only for 24-48 hours while you validate, then step up to quarantine, then reject.`,
		)}
	}

	tags := ParseDMARC(rec)
	policy := strings.ToLower(tags["p"])
	rua := tags["rua"]

	var findings []Finding
	switch policy {
	case "reject":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"DMARC policy is p=reject",
			"", rec, "",
		))
	case "quarantine":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"DMARC policy is p=quarantine",
			"For high-value / public-facing domains consider moving to p=reject.",
			rec, "",
		))
	case "none":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"DMARC policy is p=none (monitor-only, no enforcement)",
			"p=none gives you reporting but does not protect recipients from spoofing of your brand.",
			rec,
			"Move to p=quarantine once SPF and DKIM pass on legitimate traffic, then p=reject. This is also required for Gmail / Outlook bulk-sender compliance.",
		))
	case "":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"DMARC record missing required p= tag",
			"", rec,
			`Add "p=quarantine" (or "p=reject") to the DMARC record.`,
		))
	default:
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"DMARC policy is unrecognized: p="+policy,
			"Only none/quarantine/reject are valid.",
			rec,
			"Set p= to one of none, quarantine, reject.",
		))
	}

	if rua == "" {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			"DMARC has no aggregate-report address (rua=)",
			"Without rua= you never see who is sending as your domain.",
			rec,
			`Add "rua=mailto:dmarc-reports@`+probe.Domain+`" or use a DMARC report-processing service.`,
		))
	}

	// Alignment - default is relaxed; strict is recommended for high-value.
	if adkim := strings.ToLower(tags["adkim"]); adkim != "" && adkim != "s" && adkim != "r" {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			"DMARC adkim= has an invalid value",
			"adkim must be s (strict) or r (relaxed).",
			rec,
			"Set adkim=s or remove the tag (default is r).",
		))
	}
	if pct, ok := tags["pct"]; ok && pct != "" && pct != "100" {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			fmt.Sprintf("DMARC pct=%s - only this percentage of mail is subject to the policy", pct),
			"Partial-enforcement deployments should reach pct=100 quickly.",
			rec,
			"Raise pct to 100 once you are confident in legit traffic.",
		))
	}

	return findings
}

// LookupDMARC returns the first TXT record at _dmarc.<domain> starting with
// "v=DMARC1". Returns "" if none.
func LookupDMARC(ctx context.Context, r interface {
	LookupTXT(context.Context, string) ([]string, error)
}, domain string) string {
	txts, err := r.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		return ""
	}
	for _, t := range txts {
		tt := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(tt), "v=dmarc1") {
			return tt
		}
	}
	return ""
}

// ParseDMARC splits a record into tag→value. Tag names are lowercased.
func ParseDMARC(rec string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(rec, ";") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
	}
	return out
}
