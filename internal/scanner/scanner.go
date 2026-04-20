// Package scanner wires the EA checks together and produces a Result.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/TreRB/email-auth-audit/internal/checks"
	"github.com/TreRB/email-auth-audit/internal/dnsutil"
	"github.com/TreRB/email-auth-audit/internal/httpfetch"
	"github.com/TreRB/email-auth-audit/internal/report"
)

// Config drives a single scan run.
type Config struct {
	Domain        string
	DKIMSelectors []string
	OnlyChecks    []string
	DNSServer     string
	Timeout       time.Duration
	Version       string

	// Injection points for tests.
	DNS  dnsutil.Resolver
	HTTP httpfetch.Fetcher
}

// Run executes the requested checks and returns the scorecard.
func Run(ctx context.Context, cfg Config) (*report.Result, error) {
	if err := validateDomain(cfg.Domain); err != nil {
		return nil, err
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}

	// Build defaults if not injected.
	dns := cfg.DNS
	if dns == nil {
		dns = dnsutil.New(cfg.DNSServer, cfg.Timeout)
	}
	http := cfg.HTTP
	if http == nil {
		http = httpfetch.New(cfg.Timeout)
	}

	probeCtx := &checks.Context{
		Domain:        cfg.Domain,
		DKIMSelectors: cfg.DKIMSelectors,
		DNS:           dns,
		HTTP:          http,
	}

	result := &report.Result{
		Domain:  cfg.Domain,
		Version: cfg.Version,
	}

	filter := toSet(cfg.OnlyChecks)

	for _, chk := range checks.Registry() {
		if filter != nil {
			if _, ok := filter[strings.ToUpper(chk.ID())]; !ok {
				continue
			}
		}
		runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout*4)
		findings := chk.Run(runCtx, probeCtx)
		cancel()
		result.Findings = append(result.Findings, findings...)
	}

	result.Grade = ComputeGrade(result.Findings)
	return result, nil
}

// ComputeGrade produces a letter grade from scorecard findings.
// Weighted: one FAIL/HIGH = F, one FAIL/MEDIUM = D, any FAIL = C,
// any WARN = B, all PASS/INFO = A.
func ComputeGrade(fs []checks.Finding) string {
	var fails, warns int
	var highFails int
	for _, f := range fs {
		switch f.Status {
		case checks.StatusFail:
			fails++
			if f.Severity >= checks.SeverityHigh {
				highFails++
			}
		case checks.StatusWarn:
			warns++
		}
	}
	switch {
	case highFails >= 2:
		return "F"
	case highFails == 1:
		return "D"
	case fails > 0:
		return "C"
	case warns >= 3:
		return "C"
	case warns > 0:
		return "B"
	}
	return "A"
}

func toSet(in []string) map[string]struct{} {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(in))
	for _, x := range in {
		out[strings.ToUpper(x)] = struct{}{}
	}
	return out
}

// validateDomain does just enough syntactic check to bail on bad input.
// We accept anything net.LookupHost would accept - full FQDN validation is
// the resolver's job.
func validateDomain(d string) error {
	d = strings.TrimSpace(d)
	if d == "" {
		return errors.New("domain is required")
	}
	if strings.ContainsAny(d, " /\\") {
		return fmt.Errorf("invalid domain %q", d)
	}
	if _, _, err := net.SplitHostPort(d); err == nil {
		return fmt.Errorf("domain must not include a port (%q)", d)
	}
	return nil
}
