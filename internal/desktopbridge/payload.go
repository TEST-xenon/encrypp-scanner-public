// Package desktopbridge implements the hosted desktop bridge client that pairs
// with the remote Encryp server, registers local folder IDs (without paths),
// polls for scan jobs, runs the local scanner in-process, and uploads bounded
// sanitized technical findings and coverage.
package desktopbridge

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"unicode"
)

const (
	// MaxFindings caps the number of findings uploaded per scan job.
	MaxFindings = 200
	// MaxCoverage caps the number of coverage entries uploaded per scan job.
	MaxCoverage = 200
	// MaxFieldLen caps individual string fields in the uploaded payload.
	MaxFieldLen = 256
	// MaxPayloadBytes caps the JSON payload sent to /desktop/jobs/{scan_id}/complete.
	MaxPayloadBytes = 512 << 10
	// MaxScanOutputBytes caps stdout captured from the in-process scan command.
	MaxScanOutputBytes = 16 << 20
)

// Job represents a scan job returned by GET /desktop/jobs.
type Job struct {
	ScanID   string `json:"scan_id"`
	FolderID string `json:"folder_id"`
}

// Summary holds aggregate technical counts for a completed scan job.
type Summary struct {
	TotalFindings          int  `json:"total_findings"`
	WeakCount              int  `json:"weak_count"`
	QuantumVulnerableCount int  `json:"quantum_vulnerable_count"`
	CoverageGaps           int  `json:"coverage_gaps"`
	FindingsTruncated      bool `json:"findings_truncated,omitempty"`
	CoverageTruncated      bool `json:"coverage_truncated,omitempty"`
}

// Finding is a bounded, sanitized finding without source code bytes.
type Finding struct {
	Path      string   `json:"path"`
	Line      int      `json:"line,omitempty"`
	Function  string   `json:"function,omitempty"`
	Rule      string   `json:"rule,omitempty"`
	Algorithm string   `json:"algorithm,omitempty"`
	Status    string   `json:"status,omitempty"`
	Flags     []string `json:"flags,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
}

// CoverageEntry is a bounded, sanitized coverage entry without source code bytes.
type CoverageSummary struct {
	Gaps int `json:"gaps"`
}

// ResultPayload is the bounded JSON body sent to POST /desktop/jobs/{scan_id}/complete.
type ResultPayload struct {
	Summary  Summary         `json:"summary"`
	Findings []Finding       `json:"findings"`
	Coverage CoverageSummary `json:"coverage"`
}

// rawScanReport mirrors the relevant subset of encryp-inv/findings/v1 JSON output.
// Source snippets and raw expressions are intentionally omitted so they are never uploaded.
type rawScanReport struct {
	Schema   string        `json:"schema"`
	Findings []rawFinding  `json:"findings"`
	Coverage []rawCoverage `json:"coverage_gaps"`
}

type rawFinding struct {
	File      string   `json:"file"`
	Path      string   `json:"path"`
	Line      int      `json:"line"`
	Function  string   `json:"function"`
	Func      string   `json:"func"`
	Rule      string   `json:"rule"`
	Algorithm string   `json:"algorithm"`
	Status    string   `json:"status"`
	Flags     []string `json:"flags"`
	Evidence  string   `json:"evidence"`
}

type rawCoverage struct {
	File   string `json:"file"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// ExtractAndSanitize parses the in-process JSON scan report and returns a
// bounded, sanitized payload containing no local absolute paths or source code bytes.
func ExtractAndSanitize(rawJSON []byte) (ResultPayload, error) {
	if len(rawJSON) > MaxScanOutputBytes {
		return ResultPayload{}, fmt.Errorf("scan output exceeds %d bytes", MaxScanOutputBytes)
	}
	var report rawScanReport
	if err := json.Unmarshal(rawJSON, &report); err != nil {
		return ResultPayload{}, fmt.Errorf("parse scan json: %w", err)
	}
	if report.Schema != "encryp-inv/findings/v1" {
		return ResultPayload{}, fmt.Errorf("unexpected scan report schema")
	}

	payload := ResultPayload{
		Findings: make([]Finding, 0, minInt(len(report.Findings), MaxFindings)),
		Coverage: CoverageSummary{Gaps: len(report.Coverage)},
	}

	payload.Summary.TotalFindings = len(report.Findings)
	payload.Summary.CoverageGaps = len(report.Coverage)

	for i, rf := range report.Findings {
		if hasFlag(rf.Flags, "weak") || hasFlag(rf.Flags, "deprecated") {
			payload.Summary.WeakCount++
		}
		if hasFlag(rf.Flags, "quantum-vulnerable") || hasFlag(rf.Flags, "quantum") {
			payload.Summary.QuantumVulnerableCount++
		}
		if i >= MaxFindings {
			payload.Summary.FindingsTruncated = true
			continue
		}
		p := rf.Path
		if p == "" {
			p = rf.File
		}
		flags := make([]string, 0, minInt(len(rf.Flags), 8))
		for j, fl := range rf.Flags {
			if j >= 8 {
				break
			}
			s := sanitizeField(fl, 48)
			if s != "" {
				flags = append(flags, s)
			}
		}
		payload.Findings = append(payload.Findings, Finding{
			Path:      sanitizeRelPath(p),
			Line:      rf.Line,
			Function:  "",
			Rule:      sanitizeField(rf.Rule, 128),
			Algorithm: sanitizeField(rf.Algorithm, 64),
			Status:    sanitizeField(rf.Status, 32),
			Flags:     flags,
			Evidence:  sanitizeField(rf.Evidence, 64),
		})
	}

	// Enforce total serialized payload size bound by trimming findings/coverage if needed.
	for {
		b, err := json.Marshal(payload)
		if err != nil {
			return ResultPayload{}, fmt.Errorf("marshal result payload: %w", err)
		}
		if len(b) <= MaxPayloadBytes {
			return payload, nil
		}
		if len(payload.Findings) > 0 {
			payload.Findings = payload.Findings[:len(payload.Findings)/2]
			payload.Summary.FindingsTruncated = true
		} else {
			return ResultPayload{}, fmt.Errorf("result payload exceeds %d bytes", MaxPayloadBytes)
		}
	}
}

func sanitizeRelPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = stripControl(p)
	p = strings.TrimSpace(p)
	// Never send an absolute local path or a path containing traversal.
	if strings.HasPrefix(p, "/") || strings.Contains(p, ":") || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "/../") {
		return ""
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "/" {
		return ""
	}
	if len(cleaned) > MaxFieldLen {
		cleaned = cleaned[:MaxFieldLen]
	}
	return cleaned
}

func sanitizeField(s string, maxLen int) string {
	s = stripControl(s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}

func stripControl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if strings.EqualFold(strings.TrimSpace(f), target) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
