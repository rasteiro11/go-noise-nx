package noise_sv2

import (
	"crypto/sha256"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
)

// EllSwiftKey holds a private key and its 64-byte ElligatorSwift encoding.
type EllSwiftKey struct {
	Priv     *btcec.PrivateKey
	Encoding [64]byte
}

// GenerateEllSwiftKey creates an ephemeral key and its ElligatorSwift encoding.
func GenerateEllSwiftKey() (*EllSwiftKey, error) {
	priv, enc, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	return &EllSwiftKey{Priv: priv, Encoding: enc}, nil
}

// EllSwiftECDH derives a 32-byte shared secret using the peer's 64-byte EllSwift encoding and our privkey.
func EllSwiftECDH(theirs [64]byte, ours *btcec.PrivateKey) ([32]byte, error) {
	return ellswift.EllswiftECDHXOnly(theirs, ours)
}

// EllSwiftECDHHashed derives the same ECDH and hashes it with SHA-256, a common KDF input.
func EllSwiftECDHHashed(theirs [64]byte, ours *btcec.PrivateKey) ([32]byte, error) {
	ss, err := EllSwiftECDH(theirs, ours)
	if err != nil {
		return ss, err
	}
	h := sha256.Sum256(ss[:])
	return h, nil
}
