package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"encrypinv/internal/datasync"
)

// signCallTimeout bounds one call to the signing program.
const signCallTimeout = 60 * time.Second

// execSigner asks an external program that fronts a signing service: `<program> pubkey` prints the hex public key,
// `<program> sign` reads the message on standard input and prints the hex signature. No shell, no extra arguments.
type execSigner struct {
	program string
	pub     ed25519.PublicKey
}

func newExecSigner(program string) (*execSigner, error) {
	e := &execSigner{program: program}
	out, err := e.call("pubkey", nil)
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(out)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the signing program did not print a hex Ed25519 public key")
	}
	e.pub = pub
	return e, nil
}

func (e *execSigner) call(mode string, stdin []byte) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), signCallTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.program, mode)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("signing program (%s): %w: %s", mode, err, firstLine(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (e *execSigner) Public() ed25519.PublicKey { return e.pub }

func (e *execSigner) SignMessage(msg []byte) ([]byte, error) {
	out, err := e.call("sign", msg)
	if err != nil {
		return nil, err
	}
	sig, err := hex.DecodeString(out)
	if err != nil {
		return nil, errors.New("the signing program did not print a hex signature")
	}
	return sig, nil
}

// remoteSigners connects to the signing program and returns it with the installers' signer list: the service's
// key, plus the offline backup's public key when given.
func remoteSigners(program, backupPublic string) (datasync.MessageSigner, string, error) {
	e, err := newExecSigner(program)
	if err != nil {
		return nil, "", err
	}
	pubs := []ed25519.PublicKey{e.Public()}
	if backupPublic != "" {
		b, err := datasync.ParsePublicKey(backupPublic)
		if err != nil {
			return nil, "", fmt.Errorf("-backup-public: %w", err)
		}
		pubs = append(pubs, b)
	}
	return e, joinSigners(datasync.ReleaseNamespace, pubs), nil
}
