package checks

import (
	"context"
	"fmt"
	"strings"
)

// EA1SPF checks SPF presence, syntax, and the RFC 7208 10-lookup limit.
type EA1SPF struct{}

// ID implements Check.
func (c *EA1SPF) ID() string { return "EA1" }

// Name implements Check.
func (c *EA1SPF) Name() string { return "SPF presence + syntax + lookup count" }

// Run implements Check.
func (c *EA1SPF) Run(ctx context.Context, probe *Context) []Finding {
	recs := LookupSPF(ctx, probe.DNS, probe.Domain)
	if len(recs) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"no SPF record found",
			"No TXT record starting with \"v=spf1\" was returned for "+probe.Domain+".",
			"",
			"Publish a TXT record at the apex: \"v=spf1 include:<esp-spf-host> -all\". Replace <esp-spf-host> with the SPF include supplied by your email provider (e.g. _spf.google.com, spf.protection.outlook.com).",
		)}
	}
	if len(recs) > 1 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			fmt.Sprintf("%d SPF records published (RFC 7208 permits exactly one)", len(recs)),
			"Multiple v=spf1 TXT records will cause receivers to treat SPF as PermError.",
			strings.Join(recs, " | "),
			"Merge all mechanisms into a single v=spf1 TXT record and remove the others.",
		)}
	}
	rec := recs[0]

	var findings []Finding

	// Syntax validity - must end with an all-qualifier or redirect.
	if !spfTerminates(rec) {
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"SPF record has no terminating \"all\" or redirect",
			"SPF without a terminating all/redirect is ambiguous. Most receivers default to neutral which gives no protection.",
			rec,
			"Append \"-all\" (strict) or \"~all\" (softfail) to the end of the record.",
		))
	}

	// 10-lookup limit.
	count, trail, err := CountSPFLookups(ctx, probe.DNS, probe.Domain, rec, 0)
	switch {
	case err != nil:
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusWarn, SeverityLow,
			"could not fully evaluate SPF include chain",
			err.Error(),
			strings.Join(trail, " -> "),
			"Verify all include:/redirect= targets resolve. Prune stale includes.",
		))
	case count > 10:
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			fmt.Sprintf("SPF exceeds the 10 DNS-lookup limit (%d)", count),
			"RFC 7208 §4.6.4: receivers MUST abort evaluation when the count exceeds 10 and return PermError, which most treat as no SPF protection.",
			strings.Join(trail, " -> "),
			"Flatten include: chains, or move rarely-used includes behind a subdomain. Tools: spf-flatten, unlocktheinbox SPF surveyor.",
		))
	default:
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
			fmt.Sprintf("SPF published (%d DNS lookups, limit 10)", count),
			"",
			rec,
			"",
		))
	}

	return findings
}

// LookupSPF returns every TXT record at name that begins with "v=spf1" -
// case-insensitive. Chunked TXT strings (255-octet limit) are concatenated.
func LookupSPF(ctx context.Context, r interface {
	LookupTXT(context.Context, string) ([]string, error)
}, domain string) []string {
	txts, err := r.LookupTXT(ctx, domain)
	if err != nil {
		return nil
	}
	var out []string
	for _, t := range txts {
		joined := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(joined), "v=spf1") {
			out = append(out, joined)
		}
	}
	return out
}

// spfTerminates returns true if rec ends with an all mechanism or redirect=.
func spfTerminates(rec string) bool {
	low := strings.ToLower(strings.TrimSpace(rec))
	fields := strings.Fields(low)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if strings.HasPrefix(f, "redirect=") {
			return true
		}
	}
	last := fields[len(fields)-1]
	switch last {
	case "+all", "-all", "~all", "?all", "all":
		return true
	}
	return false
}

// CountSPFLookups counts DNS-consuming mechanisms per RFC 7208 §4.6.4.
// include:, a, mx, ptr, exists:, redirect= each cost one. "a" and "mx" inside
// an included record count separately. The walk is bounded (hard cap 30) to
// stop runaway chains.
func CountSPFLookups(ctx context.Context, r interface {
	LookupTXT(context.Context, string) ([]string, error)
}, origin, rec string, depth int) (int, []string, error) {
	const hardCap = 30
	trail := []string{origin}
	count := 0
	seen := map[string]bool{strings.ToLower(origin): true}

	var walk func(domain, record string, d int) error
	walk = func(domain, record string, d int) error {
		if d > hardCap {
			return fmt.Errorf("SPF recursion exceeded safety cap (%d)", hardCap)
		}
		for _, tok := range strings.Fields(record) {
			low := strings.ToLower(tok)
			// Trim qualifier for mechanism matching.
			mech := low
			if len(mech) > 0 && (mech[0] == '+' || mech[0] == '-' || mech[0] == '~' || mech[0] == '?') {
				mech = mech[1:]
			}
			switch {
			case mech == "a" || strings.HasPrefix(mech, "a:") ||
				mech == "mx" || strings.HasPrefix(mech, "mx:") ||
				mech == "ptr" || strings.HasPrefix(mech, "ptr:") ||
				strings.HasPrefix(mech, "exists:"):
				count++
			case strings.HasPrefix(mech, "include:"):
				count++
				target := strings.TrimPrefix(mech, "include:")
				if target == "" || seen[target] {
					continue
				}
				seen[target] = true
				trail = append(trail, target)
				txts, err := r.LookupTXT(ctx, target)
				if err != nil {
					continue
				}
				for _, t := range txts {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
						if err := walk(target, t, d+1); err != nil {
							return err
						}
					}
				}
			case strings.HasPrefix(mech, "redirect="):
				count++
				target := strings.TrimPrefix(mech, "redirect=")
				if target == "" || seen[target] {
					continue
				}
				seen[target] = true
				trail = append(trail, target)
				txts, err := r.LookupTXT(ctx, target)
				if err != nil {
					continue
				}
				for _, t := range txts {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
						if err := walk(target, t, d+1); err != nil {
							return err
						}
					}
				}
			}
		}
		return nil
	}

	if err := walk(origin, rec, depth); err != nil {
		return count, trail, err
	}
	return count, trail, nil
}
