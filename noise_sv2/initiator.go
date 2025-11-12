package noise_sv2

import (
	"crypto/sha256"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
)

// Initiator is a minimal translation focusing on cipher/hash state.
type Initiator struct {
	// handshake cipher state
	cs *CipherState
	// k (optional) and n are tracked inside CipherState
	ck [32]byte
	h  [32]byte
	// ephemeral keypair for ECDH (not fully used here)
	eph *btcec.PrivateKey
	// ElligatorSwift encoding of our ephemeral key
	EllSwift [64]byte
	// optional responder authority x-only pubkey
	ResponderAuthority []byte // 32 bytes or nil
	// Post-handshake ciphers
	C1 *GenericCipher
	C2 *GenericCipher
}

func (i *Initiator) Name() string                 { return "Initiator" }
func (i *Initiator) GetH() *[32]byte              { return &i.h }
func (i *Initiator) GetCK() *[32]byte             { return &i.ck }
func (i *Initiator) SetH(x [32]byte)              { i.h = x }
func (i *Initiator) SetCK(x [32]byte)             { i.ck = x }
func (i *Initiator) GetCipherState() *CipherState { return i.cs }

// NewInitiator creates a new initiator with default h from NoiseHashedProtocolNameChaCha.
func NewInitiator() (*Initiator, error) {
	// initialize ephemeral key with ElligatorSwift encoding
	priv, enc, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	cs := &CipherState{}
	i := &Initiator{cs: cs, eph: priv, EllSwift: enc}
	// Initialize chaining key (ck) to NOISE_HASHED_PROTOCOL_NAME_CHACHA and
	// handshake hash (h) to SHA256(ck) to match Rust implementation.
	copy(i.ck[:], NoiseHashedProtocolNameChaCha[:])
	hh := sha256.Sum256(NoiseHashedProtocolNameChaCha[:])
	copy(i.h[:], hh[:])
	return i, nil
}

func (i *Initiator) String() string {
	return fmt.Sprintf("Initiator{n=%d}", i.cs.Nonce())
}

// MixHash public API
func (i *Initiator) MixHash(data []byte) { mixHash(&i.h, data) }

// MixKey derives and sets AEAD key using the provided IKM (eg. ECDH result).
func (i *Initiator) MixKey(ikm []byte, useAES bool) error { return mixKey(i, ikm, useAES) }

// EncryptAndHash uses handshake cipher to encrypt and update hash.
func (i *Initiator) EncryptAndHash(plaintext []byte) ([]byte, error) {
	return encryptAndHash(i, plaintext)
}

// DecryptAndHash uses handshake cipher to decrypt and update hash.
func (i *Initiator) DecryptAndHash(ciphertext []byte) ([]byte, error) {
	return decryptAndHash(i, ciphertext)
}

// SimpleECDH computes a shared secret with a peer public key (compressed or uncompressed).
func (i *Initiator) SimpleECDH(peerPub []byte) ([32]byte, error) {
	var zero [32]byte
	pub, err := btcec.ParsePubKey(peerPub)
	if err != nil {
		return zero, err
	}
	ss := btcec.GenerateSharedSecret(i.eph, pub)
	// Hash to 32 bytes as KDF input.
	h := sha256.Sum256(ss)
	return h, nil
}

// ECDHWithEllSwift performs ECDH using peer's ElligatorSwift 64-byte encoding and our ephemeral priv.
func (i *Initiator) ECDHWithEllSwift(peerEllSwift [64]byte) ([32]byte, error) {
	return ellswift.EllswiftECDHXOnly(peerEllSwift, i.eph)
}

// Expose EllSwift encoding accessor.
func (i *Initiator) EllSwiftEncoding() [64]byte { return i.EllSwift }
