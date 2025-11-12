package noise_sv2

import (
	"crypto/sha256"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
)

// Responder mirrors Initiator state for symmetry in this minimal port.
type Responder struct {
	cs       *CipherState
	ck       [32]byte
	h        [32]byte
	eph      *btcec.PrivateKey
	EllSwift [64]byte
	// Static and authority keys (placeholders for demo)
	Static *btcec.PrivateKey
	// ElligatorSwift encoding for Static's public key (generated via EllswiftCreate in Auto ctor)
	StaticEllSwift [64]byte
	Auth           *btcec.PrivateKey
	C1             *GenericCipher
	C2             *GenericCipher
}

func (r *Responder) Name() string                 { return "Responder" }
func (r *Responder) GetH() *[32]byte              { return &r.h }
func (r *Responder) GetCK() *[32]byte             { return &r.ck }
func (r *Responder) SetH(x [32]byte)              { r.h = x }
func (r *Responder) SetCK(x [32]byte)             { r.ck = x }
func (r *Responder) GetCipherState() *CipherState { return r.cs }

// NewResponder constructs a responder with given static/auth keys but generates ephemeral via EllSwift.
// Note: StaticEllSwift is not derivable from an arbitrary static with current btcsuite API, so it remains zero.
func NewResponder(static, auth *btcec.PrivateKey) (*Responder, error) {
	priv, enc, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	cs := &CipherState{}
	r := &Responder{cs: cs, eph: priv, EllSwift: enc, Static: static, Auth: auth}
	// Initialize chaining key (ck) to NOISE_HASHED_PROTOCOL_NAME_CHACHA and
	// handshake hash (h) to SHA256(ck) to match Rust implementation.
	copy(r.ck[:], NoiseHashedProtocolNameChaCha[:])
	hh := sha256.Sum256(NoiseHashedProtocolNameChaCha[:])
	copy(r.h[:], hh[:])
	return r, nil
}

func (r *Responder) String() string { return fmt.Sprintf("Responder{n=%d}", r.cs.Nonce()) }

// ECDHWithEllSwift performs ECDH using peer's EllSwift encoding and our ephemeral priv.
func (r *Responder) ECDHWithEllSwift(peerEllSwift [64]byte) ([32]byte, error) {
	return ellswift.EllswiftECDHXOnly(peerEllSwift, r.eph)
}

// MixHash updates the handshake hash.
func (r *Responder) MixHash(data []byte) { mixHash(&r.h, data) }

// MixKey derives and sets AEAD key using the provided IKM (eg. ECDH result).
func (r *Responder) MixKey(ikm []byte, useAES bool) error { return mixKey(r, ikm, useAES) }

// NewResponderAuto creates responder generating a static key that also comes with EllSwift encoding.
func NewResponderAuto(auth *btcec.PrivateKey) (*Responder, error) {
	// Generate static via EllswiftCreate to obtain its encoding
	staticPriv, staticEnc, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	r, err := NewResponder(staticPriv, auth)
	if err != nil {
		return nil, err
	}
	r.StaticEllSwift = staticEnc
	return r, nil
}
