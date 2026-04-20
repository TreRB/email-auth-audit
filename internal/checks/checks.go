// Package checks defines the probe interface implemented by every EAn check
// and exposes a registry of all built-in checks.
package checks

import (
	"context"

	"github.com/TreRB/email-auth-audit/internal/dnsutil"
	"github.com/TreRB/email-auth-audit/internal/httpfetch"
)

// Status is PASS / WARN / FAIL for one check. Maps to scorecard cells.
type Status int

// Status levels.
const (
	StatusPass Status = iota
	StatusInfo
	StatusWarn
	StatusFail
	StatusSkipped
)

// String renders a status as an uppercase label.
func (s Status) String() string {
	switch s {
	case StatusPass:
		return "PASS"
	case StatusInfo:
		return "INFO"
	case StatusWarn:
		return "WARN"
	case StatusFail:
		return "FAIL"
	case StatusSkipped:
		return "SKIP"
	}
	return "UNKNOWN"
}

// Severity is the finding severity - used for --fail-on filtering and
// grading.
type Severity int

// Severity levels, ascending.
const (
	SeverityNone Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
)

// String renders a severity.
func (s Severity) String() string {
	switch s {
	case SeverityNone:
		return "NONE"
	case SeverityLow:
		return "LOW"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityHigh:
		return "HIGH"
	}
	return "UNKNOWN"
}

// Finding is one scorecard row.
type Finding struct {
	CheckID     string   `json:"check_id"`
	Name        string   `json:"name"`
	Status      Status   `json:"-"`
	StatusStr   string   `json:"status"`
	Severity    Severity `json:"-"`
	SeverityStr string   `json:"severity"`
	Summary     string   `json:"summary"`
	Detail      string   `json:"detail,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// NewFinding constructs a Finding and auto-populates string forms.
func NewFinding(id, name string, status Status, sev Severity, summary, detail, evidence, remediation string) Finding {
	return Finding{
		CheckID:     id,
		Name:        name,
		Status:      status,
		StatusStr:   status.String(),
		Severity:    sev,
		SeverityStr: sev.String(),
		Summary:     summary,
		Detail:      detail,
		Evidence:    evidence,
		Remediation: remediation,
	}
}

// Context is passed to every Check.Run.
type Context struct {
	Domain        string
	DKIMSelectors []string
	DNS           dnsutil.Resolver
	HTTP          httpfetch.Fetcher
}

// Check is the interface every EAn probe implements.
type Check interface {
	ID() string
	Name() string
	Run(ctx context.Context, probeCtx *Context) []Finding
}

// Registry returns every built-in check, in EA1..EA12 order.
func Registry() []Check {
	return []Check{
		&EA1SPF{},
		&EA2DKIM{},
		&EA3DMARC{},
		&EA4DMARCSubdomain{},
		&EA5MTASTS{},
		&EA6TLSRPT{},
		&EA7BIMI{},
		&EA8DNSSEC{},
		&EA9MX{},
		&EA10BulkSender{},
		&EA11OpenRelay{},
		&EA12SPFOverreach{},
	}
}

// DefaultDKIMSelectors is the bundled selector wordlist for EA2. Based on
// the selectors in widest production use across M365, Google Workspace,
// Fastmail, Resend, SendGrid, Mailgun, Amazon SES.
var DefaultDKIMSelectors = []string{
	"default",
	"google",
	"mail",
	"resend",
	"k1",
	"k2",
	"selector1",
	"selector2",
	"fm1",
	"fm2",
	"fm3",
	"dkim",
	"s1",
	"s2",
	"smtpapi",
	"mandrill",
	"mailo",
	"mailjet",
	"pm",
	"mta",
	"protonmail",
	"protonmail2",
	"protonmail3",
	"amazonses",
	"zendesk1",
	"zendesk2",
}
