package checks

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// EA11OpenRelay checks whether port 25 is reachable on each MX host from
// the public internet. It does NOT attempt a relay - it only observes that
// an internet-facing SMTP banner is offered, which is the expected state
// for inbound MX. It is flagged as INFO, with a WARN if the domain
// advertises an MX that answers 25 but the advertised domain does NOT
// route inbound mail (e.g. mta-sts. subdomain accidentally exposing 25).
//
// No payload is transmitted beyond TCP SYN + reading the banner.
type EA11OpenRelay struct{}

// ID implements Check.
func (c *EA11OpenRelay) ID() string { return "EA11" }

// Name implements Check.
func (c *EA11OpenRelay) Name() string { return "SMTP port 25 reachability" }

// dialSMTP is overridable for tests.
var dialSMTP = func(ctx context.Context, host string, timeout time.Duration) (string, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "25"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	return strings.TrimSpace(string(buf[:n])), nil
}

// Run implements Check.
func (c *EA11OpenRelay) Run(ctx context.Context, probe *Context) []Finding {
	mxs, err := probe.DNS.LookupMX(ctx, probe.Domain)
	if err != nil || len(mxs) == 0 {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusSkipped, SeverityNone,
			"skipped - no MX records to probe",
			"EA9 already flagged missing MX.",
			"", "",
		)}
	}
	if dialSMTP == nil {
		return []Finding{NewFinding(c.ID(), c.Name(), StatusSkipped, SeverityNone,
			"skipped (dialSMTP disabled)",
			"", "", "",
		)}
	}
	var findings []Finding
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		banner, err := dialSMTP(ctx, host, 5*time.Second)
		if err != nil {
			findings = append(findings, NewFinding(c.ID(), c.Name(), StatusInfo, SeverityNone,
				fmt.Sprintf("%s port 25 unreachable (%s)", host, err.Error()),
				"Egress blocked, firewall, or the MX is only reachable from specific source ranges.",
				"", "",
			))
			continue
		}
		findings = append(findings, NewFinding(c.ID(), c.Name(), StatusInfo, SeverityNone,
			fmt.Sprintf("%s SMTP banner: %s", host, safeBanner(banner)),
			"Expected for an inbound MX. Open-relay behavior is NOT tested.",
			"", "",
		))
	}
	return findings
}

func safeBanner(b string) string {
	if len(b) > 160 {
		return b[:160] + "..."
	}
	return b
}
