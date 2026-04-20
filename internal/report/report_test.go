package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/TreRB/email-auth-audit/internal/checks"
)

func sampleResult() *Result {
	return &Result{
		Domain:  "example.com",
		Version: "0.1.0",
		Grade:   "B",
		Findings: []checks.Finding{
			checks.NewFinding("EA1", "SPF", checks.StatusPass, checks.SeverityNone, "SPF published", "", "v=spf1 -all", ""),
			checks.NewFinding("EA3", "DMARC", checks.StatusWarn, checks.SeverityMedium, "DMARC p=none", "monitor-only", "v=DMARC1; p=none", "Move to quarantine."),
			checks.NewFinding("EA5", "MTA-STS", checks.StatusFail, checks.SeverityHigh, "MTA-STS missing", "", "", "Publish the DNS + policy."),
		},
	}
}

func TestWriteJSON(t *testing.T) {
	buf := &bytes.Buffer{}
	if err := WriteJSON(buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["domain"] != "example.com" {
		t.Errorf("domain: %v", m["domain"])
	}
	if m["grade"] != "B" {
		t.Errorf("grade: %v", m["grade"])
	}
}

func TestWriteText(t *testing.T) {
	buf := &bytes.Buffer{}
	if err := WriteText(buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{"example.com", "EA1", "EA5", "Grade:", "B"} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q\n---\n%s", want, s)
		}
	}
}

func TestWriteSARIF(t *testing.T) {
	buf := &bytes.Buffer{}
	if err := WriteSARIF(buf, sampleResult()); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Errorf("sarif version: %v", doc["version"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("want 1 run, got %d", len(runs))
	}
	run := runs[0].(map[string]any)
	results := run["results"].([]any)
	// Only WARN + FAIL → 2 results (EA3, EA5).
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d: %+v", len(results), results)
	}
}

func TestParseSeverity(t *testing.T) {
	sev, err := ParseSeverity("high")
	if err != nil {
		t.Fatal(err)
	}
	if sev != checks.SeverityHigh {
		t.Errorf("want high, got %v", sev)
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Fatal("bogus must error")
	}
}
