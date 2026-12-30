package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"encrypinv/internal/datasync"
	"encrypinv/internal/selfupdate"
)

// The test binary doubles as the signing program: with the seed in the environment and `pubkey` or `sign` as
// its argument it behaves like the program that fronts a signing service.
const signerSeedEnv, liarEnv = "RELEASE_TEST_SIGNER_SEED", "RELEASE_TEST_SIGNER_LIES"

func TestMain(m *testing.M) {
	if seed := os.Getenv(signerSeedEnv); seed != "" && len(os.Args) == 2 {
		raw, _ := hex.DecodeString(seed)
		key := ed25519.NewKeyFromSeed(raw)
		switch os.Args[1] {
		case "pubkey":
			fmt.Println(hex.EncodeToString(key.Public().(ed25519.PublicKey)))
		case "sign":
			msg, _ := io.ReadAll(os.Stdin)
			if os.Getenv(liarEnv) != "" {
				key = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) // answers with another key's signature
			}
			fmt.Println(hex.EncodeToString(ed25519.Sign(key, msg)))
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func remoteKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	t.Setenv(signerSeedEnv, hex.EncodeToString(seed))
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func TestReleaseSignedByASigningProgramVerifiesLikeAKeyFileRelease(t *testing.T) {
	pub := remoteKey(t)
	remote, signers, err := remoteSigners(os.Args[0], "")
	if err != nil {
		t.Fatal(err)
	}
	if want := joinSigners(datasync.ReleaseNamespace, []ed25519.PublicKey{pub}); signers != want {
		t.Fatalf("signer list %q, want %q", signers, want)
	}
	dir := t.TempDir()
	for _, tg := range targets {
		if err := os.WriteFile(filepath.Join(dir, selfupdate.AssetName(tg.goos, tg.goarch)), []byte(tg.goos+tg.goarch), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, datasync.SumsFile), []byte("abc  file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeRelease(dir, "0.7.0", "Notes", true, 30, "", "", remote); err != nil {
		t.Fatal(err)
	}
	if err := signSums(dir, "", remote); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, selfupdate.ReleaseFile))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := selfupdate.Verify(raw, []ed25519.PublicKey{pub}, time.Now(), "")
	if err != nil || rel.Version != "0.7.0" {
		t.Fatalf("release.json does not verify: %v", err)
	}
	if err := datasync.VerifySums(dir, datasync.ReleaseNamespace, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("SHA256SUMS.sig does not verify: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := selfupdate.Verify(raw, []ed25519.PublicKey{other}, time.Now(), ""); err == nil {
		t.Fatal("a release signed by the service must not verify under another key")
	}
}

func TestASigningProgramThatAnswersWithAnotherKeysSignatureIsRefused(t *testing.T) {
	remoteKey(t)
	t.Setenv(liarEnv, "1")
	remote, _, err := remoteSigners(os.Args[0], "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, datasync.SumsFile), []byte("x\n"), 0o644)
	if err := signSums(dir, "", remote); err == nil {
		t.Fatal("a signature that does not verify against the service's public key must be refused")
	}
}

func TestSigningProgramProblems(t *testing.T) {
	if _, _, err := remoteSigners(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Fatal("a missing program must be an error")
	}
	remoteKey(t)
	if _, _, err := remoteSigners(os.Args[0], "not-hex"); err == nil {
		t.Fatal("a bad backup public key must be an error")
	}
}
