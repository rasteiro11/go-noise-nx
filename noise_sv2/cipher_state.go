package noise_sv2

import (
	"encoding/binary"
	"errors"
)

// CipherState wraps an AEAD cipher instance with key/nonce state.
// It mirrors the Rust Cipher<C: AeadCipher> type.
type CipherState struct {
	k      *[32]byte
	n      uint64
	cipher AEADCipher
}

// NewCipherStateChaCha creates a CipherState using ChaCha20-Poly1305.
func NewCipherStateChaCha(key [32]byte) (*CipherState, error) {
	c, err := NewChaChaFromKey(key)
	if err != nil {
		return nil, err
	}
	kcopy := key // copy into a new backing array
	return &CipherState{k: &kcopy, n: 0, cipher: c}, nil
}

// NewCipherStateAESGCM creates a CipherState using AES-256-GCM.
func NewCipherStateAESGCM(key [32]byte) (*CipherState, error) {
	c, err := NewAESGCMFromKey(key)
	if err != nil {
		return nil, err
	}
	kcopy := key
	return &CipherState{k: &kcopy, n: 0, cipher: c}, nil
}

// SetKey sets a new key and reinitializes the underlying cipher via the provided factory.
func (cs *CipherState) SetKey(key [32]byte, factory func([32]byte) (AEADCipher, error)) error {
	impl, err := factory(key)
	if err != nil {
		return err
	}
	kcopy := key
	cs.k = &kcopy
	cs.cipher = impl
	cs.n = 0
	return nil
}

// Key returns a copy of the key if present, else false.
func (cs *CipherState) Key() (out [32]byte, ok bool) {
	if cs.k == nil {
		return out, false
	}
	return *cs.k, true
}

// Nonce returns current 64-bit counter.
func (cs *CipherState) Nonce() uint64 { return cs.n }

// SetNonce sets the 64-bit counter.
func (cs *CipherState) SetNonce(n uint64) { cs.n = n }

// NonceBytes encodes the counter as 96-bit nonce: 32-bit zeros || 64-bit LE counter.
func (cs *CipherState) NonceBytes() [12]byte {
	var out [12]byte
	binary.LittleEndian.PutUint64(out[4:], cs.n)
	return out
}

// EraseKey zeroes the key material.
func (cs *CipherState) EraseKey() {
	if cs.k != nil {
		var zero [32]byte
		*cs.k = zero
		cs.k = nil
	}
}

// EncryptWithAD encrypts plaintext with associated data, increments nonce on success.
func (cs *CipherState) EncryptWithAD(ad, plaintext []byte) ([]byte, error) {
	if cs.cipher == nil {
		return nil, ErrCipherNotInitialized
	}
	nonce := cs.NonceBytes()
	ct, err := cs.cipher.Encrypt(nonce, ad, plaintext)
	if err != nil {
		return nil, err
	}
	cs.n++
	return ct, nil
}

// DecryptWithAD decrypts ciphertext with associated data, increments nonce on success.
func (cs *CipherState) DecryptWithAD(ad, ciphertext []byte) ([]byte, error) {
	if cs.cipher == nil {
		return nil, ErrCipherNotInitialized
	}
	nonce := cs.NonceBytes()
	pt, err := cs.cipher.Decrypt(nonce, ad, ciphertext)
	if err != nil {
		return nil, err
	}
	cs.n++
	return pt, nil
}

// GenericCipher abstracts over ChaCha/AES behind a uniform API for post-handshake traffic.
type GenericCipher struct {
	state *CipherState
}

func NewGenericCipher(state *CipherState) *GenericCipher { return &GenericCipher{state: state} }

func (g *GenericCipher) Encrypt(buf []byte) ([]byte, error) {
	return g.state.EncryptWithAD(nil, buf)
}

func (g *GenericCipher) Decrypt(buf []byte) ([]byte, error) {
	return g.state.DecryptWithAD(nil, buf)
}

var (
	// ErrInvalidKeyLength indicates non-32-byte key provided.
	ErrInvalidKeyLength = errors.New("invalid key length, need 32 bytes")
)
