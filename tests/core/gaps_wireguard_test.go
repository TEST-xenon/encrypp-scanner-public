package core_test

import (
	"testing"

	"encrypinv/internal/core/finding"
)

func TestGapWireGuardConfiguration(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"wg0.conf":        "[Interface]\nPrivateKey = REDACTED\n[Peer]\nPublicKey = REDACTED\n",
		"incomplete.conf": "[Interface]\nPrivateKey = REDACTED\n",
		"swapped.conf":    "[Interface]\nPublicKey = REDACTED\n[Peer]\nPrivateKey = REDACTED\n",
		"unrelated.conf":  "[Other]\nPrivateKey = REDACTED\n[Peer]\nPublicKey = REDACTED\n",
	}
	res := manifestRun(t, scanengTree(t, files))
	count := 0
	for _, f := range res.Document.Findings {
		if f.Rule != "config-wireguard-keypair" {
			continue
		}
		if f.File != "wg0.conf" || f.Status != finding.StatusUnknown || f.Algorithm != "" {
			t.Fatalf("unexpected WireGuard finding: %+v", f)
		}
		count++
	}
	if count != 1 {
		t.Fatalf("want one unknown WireGuard finding, got %d: %+v", count, res.Document.Findings)
	}
}
