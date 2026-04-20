package checks

import (
	"context"
	"strings"
)

// EA12SPFOverreach flags permissive SPF: +all, ?all, or a record with no
// terminator. +all means "anyone in the world can send as this domain and
// pass SPF" - a straight spoofing gift.
type EA12SPFOverreach struct{}

// ID implements Check.
func (c *EA12SPFOverreach) ID() string { return "EA12" }

// Name implements Check.
func (c *EA12SPFOverreach) Name() string { return "SPF permissive overreach (+all / ?all)" }

// Run implements Check.
func (c *EA12SPFOverreach) Run(ctx context.Context, probe *Context) []Finding {
	recs := LookupSPF(ctx, probe.DNS, probe.Domain)
	if len(recs) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusSkipped, SeverityNone,
			"skipped - no SPF record (EA1 already flagged)",
			"", "", "",
		)}
	}
	rec := strings.ToLower(recs[0])
	fields := strings.Fields(rec)
	if len(fields) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"empty SPF record",
			"", recs[0],
			`Set the record to "v=spf1 include:<esp> -all"`,
		)}
	}
	last := fields[len(fields)-1]
	switch last {
	case "+all":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusFail, SeverityHigh,
			"SPF terminates with +all - any sender in the world passes SPF as this domain",
			"+all is the worst-case setting: it authorizes the entire internet.",
			recs[0],
			`Replace +all with -all (strict) or ~all (softfail).`,
		)}
	case "?all":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"SPF terminates with ?all - neutral (no protection)",
			"Receivers get no signal and typically default to pass.",
			recs[0],
			"Replace ?all with -all or ~all.",
		)}
	case "all":
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"SPF terminates with bare \"all\" (equivalent to ?all - neutral)",
			"", recs[0],
			"Add an explicit qualifier: -all or ~all.",
		)}
	}
	return []Finding{NewFinding(c.ID(), c.Name(), StatusPass, SeverityNone,
		"SPF terminator is non-permissive",
		"", recs[0], "",
	)}
}
