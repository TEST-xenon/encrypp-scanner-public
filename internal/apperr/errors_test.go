package apperr

import (
	"errors"
	"testing"
)

func TestWrapPreservesCauseAndHidesInternalMessage(t *testing.T) {
	root := errors.New("secret path /etc/shadow denied")
	err := Wrap(CodeScanIO, root, "open failed for /etc/shadow").WithContext(map[string]any{
		"token": "ghp_supersecret",
		"file":  "a.go",
	})

	if !errors.Is(err, root) {
		t.Fatalf("expected wrapped error to match root cause via errors.Is")
	}
	if !IsRetryable(err) {
		t.Fatalf("expected CodeScanIO to be retryable")
	}
	if err.Context["token"] != "[REDACTED]" {
		t.Fatalf("expected sensitive context key to be redacted, got %v", err.Context["token"])
	}
	pub := err.PublicPayload()
	if pub.Code != CodeScanIO || pub.Domain != "scanner" {
		t.Fatalf("unexpected public payload: %+v", pub)
	}
	if pub.Message == err.InternalMsg {
		t.Fatalf("expected public message to differ from internal message")
	}
}

func TestLookupFallback(t *testing.T) {
	def := Lookup(Code("DOES_NOT_EXIST"))
	if def.Code != CodeInternal {
		t.Fatalf("expected fallback to CodeInternal, got %s", def.Code)
	}
}
