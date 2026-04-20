package checks

import (
	"context"
	"fmt"
	"strings"
)

// EA5MTASTS verifies the MTA-STS DNS record and fetches the policy file.
type EA5MTASTS struct{}

// ID implements Check.
func (c *EA5MTASTS) ID() string { return "EA5" }

// Name implements Check.
func (c *EA5MTASTS) Name() string { return "MTA-STS DNS record + policy" }

// Run implements Check.
func (c *EA5MTASTS) Run(ctx context.Context, probe *Context) []Finding {
	name := "_mta-sts." + probe.Domain
	txts, err := probe.DNS.LookupTXT(ctx, name)
	if err != nil || !hasMTASTS(txts) {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"no MTA-STS record",
			"Expected TXT at _mta-sts."+probe.Domain+` with "v=STSv1; id=..."`,
			"",
			`Publish TXT _mta-sts.`+probe.Domain+`: "v=STSv1; id=20260101T000000Z" and host the policy at https://mta-sts.`+probe.Domain+`/.well-known/mta-sts.txt`,
		)}
	}

	var findings []Finding
	findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
		"MTA-STS DNS record published",
		"",
		strings.Join(txts, " | "),
		"",
	))

	// Fetch policy file.
	if probe.HTTP == nil {
		return findings
	}
	policyURL := "https://mta-sts." + probe.Domain + "/.well-known/mta-sts.txt"
	resp, ferr := probe.HTTP.Get(ctx, policyURL)
	if ferr != nil {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"MTA-STS DNS published, but policy file unreachable",
			ferr.Error(),
			policyURL,
			"Host the policy at "+policyURL+" over HTTPS (valid cert required).",
		))
		return findings
	}
	if resp.Status != 200 {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			fmt.Sprintf("MTA-STS policy returned HTTP %d", resp.Status),
			"",
			policyURL,
			"Serve the policy with HTTP 200 and content-type text/plain.",
		))
		return findings
	}
	if !resp.TLS {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"MTA-STS policy served without TLS",
			"Receivers will refuse to trust a non-HTTPS policy.",
			policyURL,
			"Serve the policy over HTTPS with a valid certificate.",
		))
		return findings
	}

	policy := ParseMTASTSPolicy(resp.Body)
	mode := strings.ToLower(policy["mode"])
	switch mode {
	case "enforce":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			"MTA-STS policy in enforce mode",
			"", resp.Body, "",
		))
	case "testing":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			"MTA-STS policy in testing mode",
			"Testing mode reports failures but does not block downgrade attacks.",
			resp.Body,
			"Flip mode: to enforce once TLS-RPT reports show clean traffic.",
		))
	case "none":
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"MTA-STS policy mode: none",
			"mode: none provides no downgrade protection.",
			resp.Body,
			"Switch mode: to enforce.",
		))
	default:
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"MTA-STS policy missing/invalid mode: value",
			"", resp.Body,
			"Set mode: enforce (or testing to start).",
		))
	}
	return findings
}

func hasMTASTS(txts []string) bool {
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
			return true
		}
	}
	return false
}

// ParseMTASTSPolicy reads a "key: value" MTA-STS policy body.
func ParseMTASTSPolicy(body string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[1])
		// "mx:" may appear multiple times; comma-join.
		if prev, ok := out[key]; ok {
			out[key] = prev + "," + val
		} else {
			out[key] = val
		}
	}
	return out
}
