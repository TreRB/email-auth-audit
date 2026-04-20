// Package main is the entry point for valtik-email-auth-audit.
//
// email-auth-audit runs SPF, DKIM, DMARC, MTA-STS, BIMI, TLS-RPT, and
// related DNS-level sender-authentication checks against a single domain
// and emits a PASS/WARN/FAIL scorecard with a letter grade.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/TreRB/email-auth-audit/internal/report"
	"github.com/TreRB/email-auth-audit/internal/scanner"
)

// Version is the CLI version. Overridable via -ldflags.
var Version = "0.1.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func run(argv []string) error {
	fs := flag.NewFlagSet("email-auth-audit", flag.ContinueOnError)
	fs.Usage = func() {
		w := fs.Output()
		fmt.Fprintf(w, "Usage: email-auth-audit [flags] <domain>\n\n")
		fmt.Fprintf(w, "Audits a domain's email-authentication posture:\n")
		fmt.Fprintf(w, "  SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, DNSSEC, MX,\n")
		fmt.Fprintf(w, "  Gmail/Outlook 2024 bulk-sender compliance, SPF overreach.\n\n")
		fmt.Fprintf(w, "Flags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(w, "\nExamples:\n")
		fmt.Fprintf(w, "  email-auth-audit valtikstudios.com\n")
		fmt.Fprintf(w, "  email-auth-audit --json example.com\n")
		fmt.Fprintf(w, "  email-auth-audit --checks EA1,EA3 example.com\n")
		fmt.Fprintf(w, "  email-auth-audit --dkim-selectors mandrill,k1 example.com\n")
		fmt.Fprintf(w, "  email-auth-audit --dns-server 1.1.1.1 example.com\n")
	}

	var (
		jsonOut       bool
		sarifOut      bool
		checksArg     string
		failOn        string
		dkimSelectors string
		dnsServer     string
		timeout       time.Duration
		showVer       bool
	)
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON scorecard")
	fs.BoolVar(&sarifOut, "sarif", false, "Emit SARIF 2.1.0")
	fs.StringVar(&checksArg, "checks", "", "Run only these checks (comma-sep: EA1,EA3)")
	fs.StringVar(&failOn, "fail-on", "", "Exit non-zero on severity >= (low|medium|high)")
	fs.StringVar(&dkimSelectors, "dkim-selectors", "", "Extra DKIM selectors (comma-sep)")
	fs.StringVar(&dnsServer, "dns-server", "", "Override DNS resolver (e.g. 1.1.1.1)")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "Per-lookup timeout")
	fs.BoolVar(&showVer, "version", false, "Print version and exit")

	if err := fs.Parse(argv); err != nil {
		return err
	}
	if showVer {
		fmt.Printf("valtik-email-auth-audit %s\n", Version)
		return nil
	}

	if fs.NArg() != 1 {
		fs.Usage()
		return fmt.Errorf("exactly one <domain> argument is required")
	}
	domain := strings.ToLower(strings.TrimSuffix(fs.Arg(0), "."))

	var only []string
	if checksArg != "" {
		for _, c := range strings.Split(checksArg, ",") {
			if c = strings.TrimSpace(c); c != "" {
				only = append(only, strings.ToUpper(c))
			}
		}
	}

	var selectors []string
	if dkimSelectors != "" {
		for _, s := range strings.Split(dkimSelectors, ",") {
			if s = strings.TrimSpace(s); s != "" {
				selectors = append(selectors, s)
			}
		}
	}

	cfg := scanner.Config{
		Domain:        domain,
		DKIMSelectors: selectors,
		OnlyChecks:    only,
		DNSServer:     dnsServer,
		Timeout:       timeout,
		Version:       Version,
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout*24)
	defer cancel()

	result, err := scanner.Run(ctx, cfg)
	if err != nil {
		return err
	}

	switch {
	case sarifOut:
		if err := report.WriteSARIF(os.Stdout, result); err != nil {
			return err
		}
	case jsonOut:
		if err := report.WriteJSON(os.Stdout, result); err != nil {
			return err
		}
	default:
		if err := report.WriteText(os.Stdout, result); err != nil {
			return err
		}
	}

	if failOn != "" {
		threshold, err := report.ParseSeverity(failOn)
		if err != nil {
			return err
		}
		if result.MaxSeverity() >= threshold {
			os.Exit(1)
		}
	}
	return nil
}
