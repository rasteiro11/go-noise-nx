package noise_sv2

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// SignatureNoiseMessage mirrors the Rust structure.
type SignatureNoiseMessage struct {
	Version       uint16
	ValidFrom     uint32
	NotValidAfter uint32
	Signature     [64]byte
}

func SignatureNoiseMessageFromBytes(b [SignatureNoiseMessageSize]byte) SignatureNoiseMessage {
	v := binary.LittleEndian.Uint16(b[0:2])
	vf := binary.LittleEndian.Uint32(b[2:6])
	nva := binary.LittleEndian.Uint32(b[6:10])
	var sig [64]byte
	copy(sig[:], b[10:74])
	return SignatureNoiseMessage{Version: v, ValidFrom: vf, NotValidAfter: nva, Signature: sig}
}

func (m SignatureNoiseMessage) ToBytes() (out [SignatureNoiseMessageSize]byte) {
	binary.LittleEndian.PutUint16(out[0:2], m.Version)
	binary.LittleEndian.PutUint32(out[2:6], m.ValidFrom)
	binary.LittleEndian.PutUint32(out[6:10], m.NotValidAfter)
	copy(out[10:74], m.Signature[:])
	return
}

func (m SignatureNoiseMessage) split() (prefix10 [10]byte, sig [64]byte) {
	binary.LittleEndian.PutUint16(prefix10[0:2], m.Version)
	binary.LittleEndian.PutUint32(prefix10[2:6], m.ValidFrom)
	binary.LittleEndian.PutUint32(prefix10[6:10], m.NotValidAfter)
	sig = m.Signature
	return
}

// Verify verifies at current time with optional authority X-only pubkey.
func (m SignatureNoiseMessage) Verify(xOnlyPub []byte, authorityXOnly []byte) (bool, error) {
	return m.VerifyWithNow(xOnlyPub, authorityXOnly, uint32(time.Now().Unix()))
}

// VerifyWithNow verifies at a provided UNIX timestamp.
func (m SignatureNoiseMessage) VerifyWithNow(xOnlyPub []byte, authorityXOnly []byte, now uint32) (bool, error) {
	if len(xOnlyPub) != 32 {
		return false, errors.New("x-only pubkey must be 32 bytes")
	}
	if authorityXOnly == nil {
		// No authority: accept as valid as per Rust behavior.
		return true, nil
	}
	if len(authorityXOnly) != 32 {
		return false, errors.New("authority x-only pubkey must be 32 bytes")
	}
	if !(m.ValidFrom <= now && m.NotValidAfter >= now) {
		return false, nil
	}
	prefix, sigBytes := m.split()
	msg := make([]byte, 0, 10+32)
	msg = append(msg, prefix[:]...)
	msg = append(msg, xOnlyPub...)
	h := sha256.Sum256(msg)

	pub, err := schnorr.ParsePubKey(authorityXOnly)
	if err != nil {
		return false, err
	}
	sig, err := schnorr.ParseSignature(sigBytes[:])
	if err != nil {
		return false, err
	}
	return sig.Verify(h[:], pub), nil
}

// Sign fills the 74-byte message (version|times|sig) using authority keypair.
func (m *SignatureNoiseMessage) Sign(staticXOnly []byte, authority *btcec.PrivateKey) error {
	if len(staticXOnly) != 32 {
		return errors.New("static x-only pubkey must be 32 bytes")
	}
	prefix, _ := m.split()
	msg := make([]byte, 0, 10+32)
	msg = append(msg, prefix[:]...)
	msg = append(msg, staticXOnly...)
	h := sha256.Sum256(msg)
	sig, err := schnorr.Sign(authority, h[:])
	if err != nil {
		return err
	}
	copy(m.Signature[:], sig.Serialize())
	return nil
}
