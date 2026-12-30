package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type shareReport struct {
	SchemaVersion   string           `json:"schema_version"`
	ScannerVersion  string           `json:"scanner_version,omitempty"`
	DataVersion     string           `json:"data_version,omitempty"`
	IncludesPaths   bool             `json:"includes_paths"`
	IncludesFuncs   bool             `json:"includes_functions"`
	IncludesSource  bool             `json:"includes_source"`
	FindingCount    int              `json:"finding_count"`
	Findings        []map[string]any `json:"findings"`
	CoverageSummary map[string]int   `json:"coverage_summary,omitempty"`
}

func shareCommand() Command {
	return Command{
		Name:    "share",
		Summary: "preview a reduced local scan report for explicit consent-based sharing (no upload)",
		Usage: strings.TrimSpace(`
Usage:
  encrypp-inv share <report.json> [--include-paths] [--include-functions] [--output reduced.json] [--preview]

Prepares a privacy-reduced report from a local 'encrypp-inv scan --format json' file.
By default, source snippets, file paths, function names, and free-text details are omitted.
This command NEVER uploads anything over the network; it displays the exact bytes and SHA-256
digest so you can review them before sharing.
`),
		Run: runShare,
	}
}

func buildReducedShareReport(raw []byte, includePaths, includeFuncs bool) ([]byte, string, error) {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, "", usageErrorf("invalid scan JSON report: %v", err)
	}
	rawFindings, _ := parsed["findings"].([]any)
	reducedFindings := make([]map[string]any, 0, len(rawFindings))
	keepFields := []string{
		"rule", "severity", "confidence", "evidence", "status",
		"algorithm", "mode", "key_bits", "curve", "hash", "padding",
		"role", "flags", "context", "triage", "line",
	}
	for _, entry := range rawFindings {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		item := make(map[string]any, len(keepFields)+2)
		for _, k := range keepFields {
			if v, exists := m[k]; exists {
				item[k] = v
			}
		}
		if includePaths {
			if v, exists := m["file"]; exists {
				item["file"] = v
			}
		}
		if includeFuncs {
			if v, exists := m["function"]; exists {
				item["function"] = v
			}
		}
		reducedFindings = append(reducedFindings, item)
	}

	covSummary := map[string]int{}
	if covFiles, ok := parsed["coverage_files"].([]any); ok {
		for _, cf := range covFiles {
			if cm, ok := cf.(map[string]any); ok {
				if st, ok := cm["status"].(string); ok && st != "" {
					covSummary[st]++
				}
			}
		}
	}

	out := shareReport{
		SchemaVersion:   "encryp-inv/share/v1",
		IncludesPaths:   includePaths,
		IncludesFuncs:   includeFuncs,
		IncludesSource:  false,
		FindingCount:    len(reducedFindings),
		Findings:        reducedFindings,
		CoverageSummary: covSummary,
	}
	if sv, ok := parsed["scanner_version"].(string); ok {
		out.ScannerVersion = sv
	}
	if dv, ok := parsed["data_version"].(string); ok {
		out.DataVersion = dv
	}
	encoded, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, "", err
	}
	encoded = append(encoded, '\n')
	sum := sha256.Sum256(encoded)
	return encoded, hex.EncodeToString(sum[:]), nil
}

func runShare(_ context.Context, env *Env, args []string) error {
	var (
		reportPath   string
		outputPath   string
		includePaths bool
		includeFuncs bool
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--include-paths":
			includePaths = true
		case "--include-functions":
			includeFuncs = true
		case "--preview":
			// Default behavior; kept explicit for clarity.
		case "--output", "-o":
			i++
			if i >= len(args) {
				return usageErrorf("missing value for %s", args[i-1])
			}
			outputPath = args[i]
		default:
			if strings.HasPrefix(args[i], "-") {
				return usageErrorf("unknown flag %q", args[i])
			}
			if reportPath != "" {
				return usageErrorf("unexpected argument %q", args[i])
			}
			reportPath = args[i]
		}
	}
	if reportPath == "" {
		return usageErrorf("missing scan JSON report path")
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return fmt.Errorf("cannot read report %s: %w", reportPath, err)
	}
	reduced, digest, err := buildReducedShareReport(raw, includePaths, includeFuncs)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Stderr, "share preview: %d bytes, sha256=%s, paths=%v, functions=%v, source=false (no upload performed)\n",
		len(reduced), digest, includePaths, includeFuncs)
	if outputPath != "" {
		cleanOut := filepath.Clean(outputPath)
		if err := os.WriteFile(cleanOut, reduced, 0o600); err != nil {
			return fmt.Errorf("cannot write reduced report %s: %w", cleanOut, err)
		}
		fmt.Fprintf(env.Stderr, "wrote reduced report to %s\n", cleanOut)
		return nil
	}
	_, err = env.Stdout.Write(reduced)
	return err
}
