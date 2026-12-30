package core_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/binary"
	stdpem "encoding/pem"
	"fmt"
	"math/big"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/pem"
)

// sshWire joins the length-prefixed strings of the SSH wire format.
func sshWire(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// sshPrivateKey builds an "OPENSSH PRIVATE KEY" block around a public blob.
// The private section is filler: the reader must not need it.
func sshPrivateKey(cipher string, public []byte) []byte {
	body := []byte("openssh-key-v1\x00")
	body = append(body, sshWire([]byte(cipher), []byte("none"), nil)...)
	body = append(body, 0, 0, 0, 1)
	body = append(body, sshWire(public, []byte("private section"))...)
	return stdpem.EncodeToMemory(&stdpem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: body})
}

func pemFacts(t *testing.T, content []byte) map[string]string {
	t.Helper()
	obs, err := observe.Checked(pem.Reader{}).Read(context.Background(), observe.File{Path: "k.pem", Lang: "pem", Content: content})
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]string{}
	for _, o := range obs {
		for _, a := range o.Args {
			facts[a.Name] = a.Value
		}
	}
	return facts
}

func TestPemreaderOpenSSHAndParameters(t *testing.T) {
	t.Parallel()
	rsaPublic := func(bits int) []byte {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return sshWire([]byte("ssh-rsa"), big.NewInt(int64(k.E)).Bytes(), append([]byte{0}, k.N.Bytes()...))
	}
	ecPublic := func(name string, c elliptic.Curve) []byte {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := k.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		return sshWire([]byte("ecdsa-sha2-"+name), []byte(name), point.Bytes())
	}
	edKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048 := rsaPublic(2048)
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 1024), big.NewInt(1))
	dh, err := asn1.Marshal(struct{ P, G *big.Int }{prime, big.NewInt(2)})
	if err != nil {
		t.Fatal(err)
	}
	x942, err := asn1.Marshal(struct{ P, G, Q *big.Int }{prime, big.NewInt(2), big.NewInt(7)})
	if err != nil {
		t.Fatal(err)
	}
	block := func(label string, der []byte) []byte {
		return stdpem.EncodeToMemory(&stdpem.Block{Type: label, Bytes: der})
	}
	cases := []struct {
		name             string
		content          []byte
		typ, bits, curve string
	}{
		{"rsa 2048", sshPrivateKey("none", rsa2048), "RSA", "2048", ""},
		{"rsa 3072", sshPrivateKey("none", rsaPublic(3072)), "RSA", "3072", ""},
		{"encrypted rsa", sshPrivateKey("aes256-ctr", rsa2048), "RSA", "2048", ""},
		{"truncated rsa blob", sshPrivateKey("none", rsa2048[:len(rsa2048)-10]), "RSA", "", ""},
		{"p256", sshPrivateKey("none", ecPublic("nistp256", elliptic.P256())), "ECDSA", "256", "P-256"},
		{"p384", sshPrivateKey("none", ecPublic("nistp384", elliptic.P384())), "ECDSA", "384", "P-384"},
		{"p521", sshPrivateKey("none", ecPublic("nistp521", elliptic.P521())), "ECDSA", "521", "P-521"},
		{"truncated ecdsa blob", sshPrivateKey("none", sshWire([]byte("ecdsa-sha2-nistp256"))), "ECDSA", "", ""},
		{"ed25519", sshPrivateKey("none", sshWire([]byte("ssh-ed25519"), edKey)), "ssh-ed25519", "", ""},
		{"dh", block("DH PARAMETERS", dh), "DH", "1024", ""},
		{"x9.42 dh", block("X9.42 DH PARAMETERS", x942), "DH", "1024", ""},
		{"ec parameters", block("EC PARAMETERS", []byte{6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7}), "", "", ""},
		{"dh that is not dh", block("DH PARAMETERS", []byte{1, 2, 3}), "", "", ""},
		{"not openssh", block("OPENSSH PRIVATE KEY", []byte("garbage")), "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := pemFacts(t, tc.content)
			if got, want := fmt.Sprintf("%s/%s/%s", f["key_type"], f["key_bits"], f["curve"]), fmt.Sprintf("%s/%s/%s", tc.typ, tc.bits, tc.curve); got != want {
				t.Fatalf("got %s want %s", got, want)
			}
		})
	}
}

// The wire name "ssh-rsa" stays a SHA-1 signature where a configuration states it.
func TestPemreaderSSHRSAKeyIsNotASignature(t *testing.T) {
	t.Parallel()
	dir := scanengTree(t, map[string]string{
		"id_rsa":      string(sshPrivateKey("none", sshWire([]byte("ssh-rsa"), []byte{1, 0, 1}, append([]byte{0x80}, make([]byte, 255)...)))),
		"sshd_config": "HostKeyAlgorithms ssh-rsa\n",
	})
	got := map[string]bool{}
	for _, f := range manifestRun(t, dir).Document.Findings {
		got[fmt.Sprintf("%s %s %d %s", f.File, f.Algorithm, f.KeyBits, f.Role)] = true
		if f.File == "id_rsa" && f.Algorithm != "RSA" {
			t.Errorf("key file: %+v", f)
		}
	}
	found := false
	for k := range got {
		found = found || k == "id_rsa RSA 2048 encrypt"
	}
	if !found || len(got) < 2 {
		t.Errorf("findings: %v", got)
	}
}
