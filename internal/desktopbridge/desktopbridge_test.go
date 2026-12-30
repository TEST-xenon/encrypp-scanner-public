package desktopbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateServerURL(t *testing.T) {
	if _, err := ValidateServerURL("https://encrypp.com", false); err != nil {
		t.Fatalf("expected valid https url, got %v", err)
	}
	if _, err := ValidateServerURL("http://encrypp.com", false); err == nil {
		t.Fatal("expected error for http non-localhost")
	}
	if _, err := ValidateServerURL("http://127.0.0.1:8080", false); err == nil {
		t.Fatal("expected error for http localhost without flag")
	}
	if got, err := ValidateServerURL("http://127.0.0.1:8080/", true); err != nil || got != "http://127.0.0.1:8080" {
		t.Fatalf("expected allowed localhost url, got %q, %v", got, err)
	}
	if _, err := ValidateServerURL("https://user:pass@encrypp.com", false); err == nil {
		t.Fatal("expected error for userinfo")
	}
	if _, err := ValidateServerURL("https://encrypp.com?x=1", false); err == nil {
		t.Fatal("expected error for query")
	}
}

func TestResolveFolders(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "notadir.txt")
	if err := os.WriteFile(file, []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	folders, err := ResolveFolders([]string{"repo=" + dir})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(folders) != 1 || folders[0].ID != "repo" {
		t.Fatalf("unexpected folders: %+v", folders)
	}
	if _, err := ResolveFolders([]string{"repo=" + dir, "repo=" + dir}); err == nil {
		t.Fatal("expected error for duplicate folder ID")
	}
	if _, err := ResolveFolders([]string{"f=" + file}); err == nil {
		t.Fatal("expected error for non-directory path")
	}
}

func TestExtractAndSanitize(t *testing.T) {
	raw := `{
		"schema": "encryp-inv/findings/v1",
		"findings": [{
			"path": "C:\\Users\\alice\\secret\\src\\app.go",
			"line": 42,
			"function": "encrypt\nSecret",
			"rule": "crypto.md5",
			"algorithm": "MD5",
			"status": "resolved",
			"flags": ["weak"],
			"evidence": "called",
			"snippet": "SECRET_KEY_BYTES_MUST_NOT_LEAK"
		}],
		"coverage_gaps": [{
			"file": "/home/alice/repo/skip.bin",
			"reason": "binary"
		}]
	}`
	payload, err := ExtractAndSanitize([]byte(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if payload.Summary.TotalFindings != 1 || payload.Summary.WeakCount != 1 || payload.Summary.CoverageGaps != 1 {
		t.Fatalf("unexpected summary: %+v", payload.Summary)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	s := string(encoded)
	if strings.Contains(s, "SECRET_KEY_BYTES_MUST_NOT_LEAK") {
		t.Fatal("snippet leaked into payload")
	}
	if strings.Contains(s, "C:") || strings.Contains(s, "\\") {
		t.Fatalf("windows drive/backslash not sanitized: %s", s)
	}
	if strings.Contains(s, "Users") || strings.Contains(s, "alice") || strings.Contains(s, "function") || strings.Contains(s, "skip.bin") {
		t.Fatalf("local path or function name leaked: %s", s)
	}
	if strings.Contains(s, "\n") {
		t.Fatalf("newline not sanitized: %s", s)
	}
}

func TestRunFailsClosedWithoutShareResults(t *testing.T) {
	dir := t.TempDir()
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := Run(context.Background(), Config{
		ServerURL:      srv.URL,
		AllowLocalhost: true,
		PairCode:       "CODE123",
		FolderSpecs:    []string{"app=" + dir},
		ShareResults:   false,
		Scanner:        func(ctx context.Context, p string) ([]byte, error) { return []byte(`{}`), nil },
	}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected error when ShareResults is false")
	}
	if called {
		t.Fatal("server should not be contacted when ShareResults is false")
	}
}

func TestRunEndToEndFlow(t *testing.T) {
	dir := t.TempDir()
	const token = "super-secret-device-token"

	var (
		mu             sync.Mutex
		gotFolderBody  string
		gotComplete    string
		gotAuthHeader  string
		jobsServedOnce bool
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/desktop/pair/claim":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"device_token": token,
				"device_id":    "dev-1",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/desktop/folders":
			gotAuthHeader = r.Header.Get("Authorization")
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			gotFolderBody = buf.String()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/desktop/jobs":
			if !jobsServedOnce {
				jobsServedOnce = true
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jobs": []map[string]string{{"scan_id": "scan-42", "folder_id": "app"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/desktop/jobs/scan-42/complete":
			buf := new(bytes.Buffer)
			_, _ = buf.ReadFrom(r.Body)
			gotComplete = buf.String()
			w.WriteHeader(http.StatusOK)
			cancel()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var logs bytes.Buffer
	err := Run(ctx, Config{
		ServerURL:      srv.URL,
		AllowLocalhost: true,
		PairCode:       "PAIR-99",
		FolderSpecs:    []string{"app=" + dir},
		ShareResults:   true,
		PollInterval:   10 * time.Millisecond,
		Scanner: func(ctx context.Context, p string) ([]byte, error) {
			return []byte(`{"schema":"encryp-inv/findings/v1","findings":[{"file":"a.go","line":1,"algorithm":"RSA","flags":["quantum-vulnerable"],"snippet":"DO_NOT_SEND"}],"coverage_gaps":[]}`), nil
		},
		Approve: func(_ context.Context, _ Job, _ ResultPayload) bool { return true },
	}, &logs)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatal("device token leaked into logs")
	}
	if gotAuthHeader != "Bearer "+token {
		t.Fatalf("unexpected auth header: %q", gotAuthHeader)
	}
	if strings.Contains(gotFolderBody, dir) {
		t.Fatalf("local path leaked in folder registration: %s", gotFolderBody)
	}
	if strings.Contains(gotComplete, "DO_NOT_SEND") {
		t.Fatalf("snippet leaked in completion payload: %s", gotComplete)
	}
	if !strings.Contains(gotComplete, `"quantum_vulnerable_count":1`) {
		t.Fatalf("expected summary count in completion payload: %s", gotComplete)
	}
	if !strings.Contains(gotComplete, `"coverage":{"gaps":0}`) {
		t.Fatalf("expected aggregate coverage object in completion payload: %s", gotComplete)
	}
}

func TestRunDeclinedReportIsNotUploaded(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var completed, declined bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/desktop/pair/claim":
			_ = json.NewEncoder(w).Encode(map[string]string{"device_token": "device-secret", "device_id": "d1"})
		case r.URL.Path == "/desktop/folders":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/desktop/jobs":
			_ = json.NewEncoder(w).Encode(map[string]any{"jobs": []map[string]string{{"scan_id": "job1", "folder_id": "repo"}}})
		case r.URL.Path == "/desktop/jobs/job1/fail":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			declined = body["reason"] == "sharing_declined"
			w.WriteHeader(http.StatusOK)
			cancel()
		case r.URL.Path == "/desktop/jobs/job1/complete":
			completed = true
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	_ = Run(ctx, Config{
		ServerURL: srv.URL, AllowLocalhost: true, PairCode: "PAIR", ShareResults: true,
		FolderSpecs: []string{"repo=" + dir}, PollInterval: 10 * time.Millisecond,
		Scanner: func(context.Context, string) ([]byte, error) {
			return []byte(`{"schema":"encryp-inv/findings/v1","findings":[{"file":"a.go","line":1,"rule":"crypto.md5"}]}`), nil
		},
		Approve: func(context.Context, Job, ResultPayload) bool { return false },
	}, io.Discard)
	if !declined || completed {
		t.Fatalf("declined=%v completed=%v", declined, completed)
	}
}
