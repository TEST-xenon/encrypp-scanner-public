package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

func TestSharePreviewOmitsSensitiveFieldsByDefault(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "scan.json")
	sample := `{
		"scanner_version": "0.3.0",
		"data_version": "2026.12.1",
		"findings": [{
			"rule": "weak.hash",
			"severity": "high",
			"evidence": "called",
			"algorithm": "MD5",
			"file": "secret/internal/auth.py",
			"function": "compute_customer_token",
			"detail": "raw secret snippet do not share",
			"line": 12
		}],
		"coverage_files": [{"file": "secret/internal/auth.py", "status": "read"}]
	}`
	if err := os.WriteFile(reportPath, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	env := &commands.Env{Stdout: &stdout, Stderr: &stderr, Getenv: func(string) string { return "" }}
	code := commands.Run(context.Background(), []string{"share", reportPath}, env)
	if code != commands.ExitOK {
		t.Fatalf("expected ExitOK, got %d (stderr=%s)", code, stderr.String())
	}
	body := stdout.String()
	for _, forbidden := range []string{"secret/internal/auth.py", "compute_customer_token", "raw secret snippet"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("reduced default report leaked %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(stderr.String(), "no upload performed") || !strings.Contains(stderr.String(), "sha256=") {
		t.Fatalf("expected consent preview metadata on stderr, got: %s", stderr.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if decoded["includes_paths"] != false || decoded["includes_functions"] != false || decoded["includes_source"] != false {
		t.Fatalf("unexpected include flags: %v", decoded)
	}

	// Explicit opt-in includes paths and functions, never raw detail/source.
	stdout.Reset()
	stderr.Reset()
	code = commands.Run(context.Background(), []string{"share", reportPath, "--include-paths", "--include-functions"}, env)
	if code != commands.ExitOK {
		t.Fatalf("expected ExitOK with opt-in flags, got %d", code)
	}
	body = stdout.String()
	if !strings.Contains(body, "secret/internal/auth.py") || !strings.Contains(body, "compute_customer_token") {
		t.Fatalf("expected opted-in fields present: %s", body)
	}
	if strings.Contains(body, "raw secret snippet") {
		t.Fatalf("source detail must never be included: %s", body)
	}
}
