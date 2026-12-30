package datasync

import (
	"crypto/ed25519"
	"errors"
)

// MessageSigner signs messages with a key this process never holds: a signing service does. It lets a release
// tool ask for signatures without the private key being on the machine that builds the release.
type MessageSigner interface {
	Public() ed25519.PublicKey
	SignMessage(msg []byte) ([]byte, error)
}

// signRemote asks ms to sign msg and refuses any answer that is not a valid signature by ms.Public().
func signRemote(ms MessageSigner, msg []byte) ([]byte, error) {
	pub := ms.Public()
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the signing service gave no usable public key")
	}
	sig, err := ms.SignMessage(msg)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("the signing service returned a signature that does not verify")
	}
	return sig, nil
}

// SignSSHRemote is SignSSH with the signature made by a signing service.
func SignSSHRemote(namespace string, msg []byte, ms MessageSigner) ([]byte, error) {
	digest := sshDigest(msg)
	sig, err := signRemote(ms, sshsigSignedData(namespace, sshsigHashAlg, digest))
	if err != nil {
		return nil, err
	}
	return armourSSH(namespace, ms.Public(), sig), nil
}
