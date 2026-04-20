// Package report renders scanner results.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/TreRB/email-auth-audit/internal/checks"
)

// Result is the top-level scorecard.
type Result struct {
	Domain   string           `json:"domain"`
	Version  string           `json:"tool_version"`
	Grade    string           `json:"grade"`
	Findings []checks.Finding `json:"findings"`
}

// MaxSeverity returns the highest severity of any finding.
func (r *Result) MaxSeverity() checks.Severity {
	var max checks.Severity
	for _, f := range r.Findings {
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max
}

// ParseSeverity converts low/medium/high into checks.Severity.
func ParseSeverity(s string) (checks.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return checks.SeverityLow, nil
	case "medium", "med":
		return checks.SeverityMedium, nil
	case "high":
		return checks.SeverityHigh, nil
	case "":
		return checks.SeverityNone, errors.New("empty severity")
	}
	return checks.SeverityNone, fmt.Errorf("unknown severity %q", s)
}

// WriteJSON emits the Result as indented JSON.
func WriteJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText renders the human-readable scorecard.
func WriteText(w io.Writer, r *Result) error {
	fmt.Fprintf(w, "\nEMAIL AUTH AUDIT  domain: %s\n\n", r.Domain)

	sorted := append([]checks.Finding(nil), r.Findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].CheckID < sorted[j].CheckID
	})

	// Scorecard table.
	fmt.Fprintln(w, "  Scorecard")
	fmt.Fprintln(w, "  ---------")
	for _, f := range sorted {
		tag := fmt.Sprintf("[%s]", f.StatusStr)
		fmt.Fprintf(w, "  %-6s  %-5s  %s  %s\n", f.CheckID, tag, padSeverity(f.SeverityStr), f.Summary)
	}
	fmt.Fprintln(w)

	// Remediation block, only failing / warning rows.
	remCount := 0
	for _, f := range sorted {
		if f.Status != checks.StatusFail && f.Status != checks.StatusWarn {
			continue
		}
		if remCount == 0 {
			fmt.Fprintln(w, "  Remediation")
			fmt.Fprintln(w, "  -----------")
		}
		remCount++
		fmt.Fprintf(w, "  %s %s\n", f.CheckID, f.Summary)
		if f.Detail != "" {
			fmt.Fprintf(w, "        detail: %s\n", f.Detail)
		}
		if f.Evidence != "" {
			fmt.Fprintf(w, "        evidence: %s\n", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Fprintf(w, "        fix: %s\n", f.Remediation)
		}
		fmt.Fprintln(w)
	}
	if remCount > 0 {
		fmt.Fprintln(w)
	}

	counts := statusCounts(sorted)
	fmt.Fprintf(w, "  Summary: %d PASS, %d WARN, %d FAIL, %d INFO, %d SKIP\n",
		counts[checks.StatusPass],
		counts[checks.StatusWarn],
		counts[checks.StatusFail],
		counts[checks.StatusInfo],
		counts[checks.StatusSkipped],
	)
	fmt.Fprintf(w, "  Grade:   %s\n\n", r.Grade)
	return nil
}

// WriteSARIF emits a minimal SARIF 2.1.0 document.
func WriteSARIF(w io.Writer, r *Result) error {
	type sarifResult struct {
		RuleID    string `json:"ruleId"`
		Level     string `json:"level"`
		Message   struct {
			Text string `json:"text"`
		} `json:"message"`
	}
	type sarifRule struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		ShortDescription struct {
			Text string `json:"text"`
		} `json:"shortDescription"`
	}
	type sarifTool struct {
		Driver struct {
			Name    string       `json:"name"`
			Version string       `json:"version"`
			Rules   []sarifRule  `json:"rules"`
		} `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}

	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
	}
	run := sarifRun{}
	run.Tool.Driver.Name = "valtik-email-auth-audit"
	run.Tool.Driver.Version = r.Version

	seenRules := map[string]bool{}
	for _, f := range r.Findings {
		if !seenRules[f.CheckID] {
			seenRules[f.CheckID] = true
			rule := sarifRule{ID: f.CheckID, Name: f.Name}
			rule.ShortDescription.Text = f.Name
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rule)
		}
		if f.Status == checks.StatusPass || f.Status == checks.StatusInfo || f.Status == checks.StatusSkipped {
			continue
		}
		res := sarifResult{RuleID: f.CheckID, Level: sarifLevel(f.Status, f.Severity)}
		res.Message.Text = f.Summary
		if f.Remediation != "" {
			res.Message.Text += "  Fix: " + f.Remediation
		}
		run.Results = append(run.Results, res)
	}
	doc.Runs = []sarifRun{run}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(st checks.Status, sev checks.Severity) string {
	if st == checks.StatusFail {
		return "error"
	}
	if st == checks.StatusWarn {
		if sev >= checks.SeverityHigh {
			return "error"
		}
		return "warning"
	}
	return "note"
}

func statusCounts(fs []checks.Finding) map[checks.Status]int {
	out := map[checks.Status]int{}
	for _, f := range fs {
		out[f.Status]++
	}
	return out
}

func padSeverity(s string) string {
	return fmt.Sprintf("%-6s", s)
}
