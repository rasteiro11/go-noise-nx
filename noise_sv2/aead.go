package noise_sv2

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// AEADCipher abstracts an AEAD cipher implementation (ChaCha20-Poly1305 or AES-256-GCM).
// Methods operate in-place on the provided buffer, returning an appended ciphertext with tag
// or the decrypted plaintext after authentication. For simplicity we expose Encrypt/Decrypt
// that take and return new byte slices (not strictly in-place) to align with Go's AEAD API.
type AEADCipher interface {
	Encrypt(nonce [12]byte, ad []byte, plaintext []byte) ([]byte, error)
	Decrypt(nonce [12]byte, ad []byte, ciphertext []byte) ([]byte, error)
}

// ChaChaCipher implements AEADCipher using ChaCha20-Poly1305.
type ChaChaCipher struct {
	impl cipher.AEAD
}

func NewChaChaFromKey(key [32]byte) (*ChaChaCipher, error) {
	c, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return &ChaChaCipher{impl: c}, nil
}

func (c *ChaChaCipher) Encrypt(nonce [12]byte, ad []byte, plaintext []byte) ([]byte, error) {
	return c.impl.Seal(nil, nonce[:], plaintext, ad), nil
}

func (c *ChaChaCipher) Decrypt(nonce [12]byte, ad []byte, ciphertext []byte) ([]byte, error) {
	pt, err := c.impl.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	return pt, nil
}

// AESGCMCipher implements AEADCipher using AES-256-GCM.
type AESGCMCipher struct {
	impl cipher.AEAD
}

func NewAESGCMFromKey(key [32]byte) (*AESGCMCipher, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &AESGCMCipher{impl: gcm}, nil
}

func (a *AESGCMCipher) Encrypt(nonce [12]byte, ad []byte, plaintext []byte) ([]byte, error) {
	return a.impl.Seal(nil, nonce[:], plaintext, ad), nil
}

func (a *AESGCMCipher) Decrypt(nonce [12]byte, ad []byte, ciphertext []byte) ([]byte, error) {
	pt, err := a.impl.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	return pt, nil
}

// ErrCipherNotInitialized returned when attempting operations without instantiated cipher.
var ErrCipherNotInitialized = errors.New("cipher not initialized")
