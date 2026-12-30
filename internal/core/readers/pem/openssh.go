package pem

// Facts from the parts of a key block that are not DER certificates or keys:
// the public-key blob of an OpenSSH private key, and DH parameters.

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"encrypinv/internal/core/observe"
)

// sshStrings reads the length-prefixed strings of the SSH wire format. Once a
// length runs past the end, every later read is empty and ok is false.
type sshStrings struct {
	rest []byte
	ok   bool
}

func (s *sshStrings) next() []byte {
	if !s.ok || len(s.rest) < 4 {
		s.ok = false
		return nil
	}
	n := binary.BigEndian.Uint32(s.rest)
	if uint64(n) > uint64(len(s.rest)-4) {
		s.ok = false
		return nil
	}
	v := s.rest[4 : 4+n]
	s.rest = s.rest[4+n:]
	return v
}

// openSSHPublicBlob returns the public key of an "OPENSSH PRIVATE KEY" block,
// which is not DER: magic, cipher, KDF, KDF options, number of keys, public
// key. The public key is outside the encryption.
func openSSHPublicBlob(data []byte) []byte {
	rest, ok := bytes.CutPrefix(data, []byte("openssh-key-v1\x00"))
	s := &sshStrings{rest: rest, ok: ok}
	s.next()
	s.next()
	s.next()
	if !s.ok || len(s.rest) < 4 {
		return nil
	}
	s.rest = s.rest[4:]
	return s.next()
}

var sshCurves = map[string]elliptic.Curve{
	"nistp256": elliptic.P256(),
	"nistp384": elliptic.P384(),
	"nistp521": elliptic.P521(),
}

// openSSHFacts names the key of an OpenSSH private key. The wire type "ssh-rsa"
// is also the name of an RSA signature with SHA-1, so an RSA or ECDSA key is
// named by what it is, not by that string. A size is given only when the blob
// holds it.
func openSSHFacts(data []byte) []observe.Arg {
	s := &sshStrings{rest: openSSHPublicBlob(data), ok: true}
	wire := string(s.next())
	if wire == "" {
		return nil
	}
	switch {
	case wire == "ssh-rsa":
		facts := []observe.Arg{fact("key_type", "RSA", observe.LitString)}
		s.next() // public exponent
		n := new(big.Int).SetBytes(s.next())
		if s.ok && n.Sign() > 0 {
			facts = append(facts, fact("key_bits", fmt.Sprint(n.BitLen()), observe.LitNumber))
		}
		return facts
	case strings.HasPrefix(wire, "ecdsa-sha2-"):
		facts := []observe.Arg{fact("key_type", "ECDSA", observe.LitString)}
		name := string(s.next())
		point := s.next()
		if c := sshCurves[name]; c != nil && s.ok && len(point) > 0 && wire == "ecdsa-sha2-"+name {
			facts = append(facts, fact("key_bits", fmt.Sprint(c.Params().BitSize), observe.LitNumber), fact("curve", c.Params().Name, observe.LitString))
		}
		return facts
	}
	return []observe.Arg{fact("key_type", observe.Sanitize(wire), observe.LitString)}
}

// dhFacts reads the prime of DH parameters (PKCS #3, or X9.42 with more fields
// after the generator).
func dhFacts(der []byte) []observe.Arg {
	var params struct{ P, G *big.Int }
	rest, err := asn1.Unmarshal(der, &params)
	if err != nil || len(rest) != 0 || params.P.Sign() <= 0 || params.G.Sign() <= 0 {
		return nil
	}
	return []observe.Arg{fact("key_type", "DH", observe.LitString), fact("key_bits", fmt.Sprint(params.P.BitLen()), observe.LitNumber)}
}
