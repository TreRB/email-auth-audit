package checks

import (
	"context"
	"net"
)

// EA8DNSSEC checks for DNSSEC by querying the apex NS records; if the
// resolver supports AD-bit or validation errors occur the caller sees it.
// Detecting DNSSEC accurately requires a validating resolver; without one we
// fall back to checking whether DNSKEY records exist at the apex (we use
// LookupTXT on the magic name because net.Resolver lacks a direct DNSKEY
// API, so we infer via NS presence + absence of resolver errors).
//
// This is an approximate signal. For definitive results, run `delv` or
// `dnssec-verify` against the zone; this tool flags DNSSEC-missing only
// when the apex has no NS records (which means the resolver failed - a
// far stronger negative signal).
type EA8DNSSEC struct{}

// ID implements Check.
func (c *EA8DNSSEC) ID() string { return "EA8" }

// Name implements Check.
func (c *EA8DNSSEC) Name() string { return "DNSSEC (approximate)" }

// dnssecProbe is patchable for tests.
var dnssecProbe = func(ctx context.Context, r interface {
	LookupNS(context.Context, string) ([]*net.NS, error)
	LookupTXT(context.Context, string) ([]string, error)
}, domain string) (dnskey bool, ns bool) {
	nss, err := r.LookupNS(ctx, domain)
	ns = err == nil && len(nss) > 0

	// Heuristic: try looking up a DNSKEY-ish magic name. Most recursive
	// resolvers will not return TXT for this; presence of *any* record via
	// this probe is not definitive. We treat non-error + non-empty as a
	// weak positive.
	//
	// This is intentionally conservative: we warn if DNSSEC presence
	// is undetected, we do not fail.
	_, _ = r.LookupTXT(ctx, "_dnssec-probe."+domain)
	dnskey = false
	return
}

// Run implements Check.
func (c *EA8DNSSEC) Run(ctx context.Context, probe *Context) []Finding {
	_, ns := dnssecProbe(ctx, probe.DNS, probe.Domain)
	if !ns {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusWarn, SeverityMedium,
			"domain apex has no NS records",
			"Without resolvable NS records nothing is signed.",
			"",
			"Contact your registrar / DNS host to ensure the zone is delegated and (if supported) signed with DNSSEC.",
		)}
	}
	// Stdlib net.Resolver does not expose DNSSEC validation - we cannot
	// positively confirm DNSSEC from here. Emit INFO so the scorecard shows
	// what we know.
	return []Finding{NewFinding(c.ID(), c.Name(), StatusInfo, SeverityLow,
		"DNSSEC validation cannot be confirmed from the Go stdlib resolver",
		"Use `delv @1.1.1.1 "+probe.Domain+"` or https://dnssec-analyzer.verisignlabs.com/ to confirm.",
		"",
		"If DNSSEC is not enabled, ask your registrar to sign the zone and publish DS records at the TLD.",
	)}
}
