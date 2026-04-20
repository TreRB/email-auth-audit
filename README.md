# valtik-email-auth-audit

One-shot CLI that audits a domain's email authentication posture. Runs SPF,
DKIM, DMARC, MTA-STS, TLS-RPT, BIMI, DNSSEC, MX, and the 2024 Gmail +
Microsoft bulk-sender DNS requirements. Emits a PASS/WARN/FAIL scorecard
with a letter grade and remediation snippets.

Valtik Studios. MIT licensed.

## Install

```
go install github.com/TreRB/email-auth-audit/cmd/email-auth-audit@latest
```

Or build from source:

```
git clone https://github.com/TreRB/email-auth-audit
cd email-auth-audit
go build -o email-auth-audit ./cmd/email-auth-audit
```

## Usage

```
email-auth-audit [flags] <domain>
```

### Flags

| Flag | Description |
|------|-------------|
| `--json` | Emit JSON scorecard |
| `--sarif` | Emit SARIF 2.1.0 (for GitHub code-scanning) |
| `--checks EA1,EA3` | Run only the listed checks |
| `--dkim-selectors s1,s2` | Extra DKIM selectors to try in addition to the built-in list |
| `--dns-server 1.1.1.1` | Override the DNS resolver |
| `--timeout 5s` | Per-lookup timeout |
| `--fail-on low\|medium\|high` | Exit non-zero on severity at or above |
| `--version` | Print version and exit |

### Examples

```
email-auth-audit valtikstudios.com
email-auth-audit --json example.com
email-auth-audit --checks EA1,EA3 example.com
email-auth-audit --dkim-selectors mandrill,k1 example.com
email-auth-audit --dns-server 1.1.1.1 example.com
email-auth-audit --fail-on high example.com
```

## Checks

| ID | Name | What it flags |
|----|------|---------------|
| EA1 | SPF presence + syntax + lookup count | Missing, duplicate, unterminated, or over-10-lookup SPF |
| EA2 | DKIM selector discovery | Selector wordlist miss, revoked keys, testing-mode (t=y) |
| EA3 | DMARC presence + policy | Missing DMARC, p=none, missing rua=, low pct= |
| EA4 | DMARC subdomain policy (sp=) | Subdomain policy weaker than apex |
| EA5 | MTA-STS DNS + policy | Missing DNS, unreachable policy, non-TLS policy, mode=testing |
| EA6 | TLS-RPT | Missing or malformed \_smtp.\_tls record |
| EA7 | BIMI + VMC | Missing logo URL, missing VMC authority evidence |
| EA8 | DNSSEC (approximate) | Best-effort signal via stdlib resolver |
| EA9 | MX records + resolution | No MX, dangling MX hostname |
| EA10 | Gmail + Outlook 2024 bulk-sender DNS rules | SPF, DKIM, DMARC p>=quarantine all present |
| EA11 | SMTP port 25 reachability | Informational banner check against each MX (no relay attempt) |
| EA12 | SPF permissive overreach | +all, ?all, bare all |

EA11 never attempts to relay. It opens a TCP connection to port 25, reads
the banner, and closes the socket. No SMTP commands are sent.

## Scorecard output

```
EMAIL AUTH AUDIT  domain: valtikstudios.com

  Scorecard
  ---------
  EA1    [PASS]  NONE    SPF published (2 DNS lookups, limit 10)
  EA2    [PASS]  NONE    DKIM keys found at selector(s): resend
  EA3    [WARN]  MEDIUM  DMARC policy is p=none (monitor-only, no enforcement)
  EA4    [WARN]  MEDIUM  subdomain policy is none ...
  EA5    [WARN]  MEDIUM  no MTA-STS record
  ...
  EA12   [PASS]  NONE    SPF terminator is non-permissive

  Remediation
  -----------
  EA3 DMARC policy is p=none (monitor-only, no enforcement)
        detail: p=none gives you reporting but does not protect recipients from spoofing of your brand.
        evidence: v=DMARC1; p=none; rua=mailto:dmarc@valtikstudios.com
        fix: Move to p=quarantine once SPF and DKIM pass on legitimate traffic, then p=reject.

  Summary: 6 PASS, 4 WARN, 0 FAIL, 2 INFO, 0 SKIP
  Grade:   B
```

Pass `--json` for structured output, or `--sarif` for GitHub code-scanning.

## Grading

- **A** - all PASS or INFO, no WARN
- **B** - 1 or 2 WARN
- **C** - 3+ WARN or any FAIL below HIGH severity
- **D** - exactly one HIGH-severity FAIL
- **F** - two or more HIGH-severity FAILs

## Authorization

This tool performs only passive DNS lookups and one HTTPS GET of the
MTA-STS policy file (which is a published, public document). EA11 opens a
TCP connection to port 25 and reads the banner; no SMTP command is sent.
None of this requires authorization to run against any domain you like.

That said, a scorecard on someone else's domain is not a pentest. It is a
free-check. Use it as a lead generator for legitimate customer work.

## Dependencies

The Go stdlib only. No runtime dependencies. The module declares `go 1.22`
and uses no third-party packages.

## License

MIT. See [LICENSE](./LICENSE).
