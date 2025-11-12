package noise_sv2

import (
	"crypto/sha256"
)

// HandshakeOp defines common operations state needs to implement for the NX handshake.
type HandshakeOp interface {
	Name() string
	GetH() *[32]byte
	GetCK() *[32]byte
	SetH([32]byte)
	SetCK([32]byte)
	GetCipherState() *CipherState
}

// mixHash updates h = SHA256(h || data)
func mixHash(h *[32]byte, data []byte) {
	c := sha256.New()
	c.Write(h[:])
	c.Write(data)
	sum := c.Sum(nil)
	copy(h[:], sum)
}

// mixKey updates chaining key and sets handshake cipher key via HKDF.
func mixKey(hs HandshakeOp, ikm []byte, useAES bool) error {
	ck := hs.GetCK()
	out1, out2 := HKDF2(ck, ikm)
	hs.SetCK(out1)
	// out2 is AEAD key
	var err error
	if useAES {
		err = hs.GetCipherState().SetKey(out2, func(k [32]byte) (AEADCipher, error) { return NewAESGCMFromKey(k) })
	} else {
		err = hs.GetCipherState().SetKey(out2, func(k [32]byte) (AEADCipher, error) { return NewChaChaFromKey(k) })
	}
	return err
}

// encryptAndHash encrypts in place and updates handshake hash with ciphertext.
func encryptAndHash(hs HandshakeOp, buf []byte) ([]byte, error) {
	h := hs.GetH()
	ct, err := hs.GetCipherState().EncryptWithAD(h[:], buf)
	if err != nil {
		return nil, err
	}
	mixHash(h, ct)
	return ct, nil
}

// decryptAndHash decrypts in place and updates handshake hash with ciphertext.
func decryptAndHash(hs HandshakeOp, buf []byte) ([]byte, error) {
	h := hs.GetH()
	// Decrypt first using current handshake hash as AD, then mix the ciphertext
	// into the hash, matching the Rust implementation semantics.
	pt, err := hs.GetCipherState().DecryptWithAD(h[:], buf)
	if err != nil {
		return nil, err
	}
	mixHash(h, buf)
	return pt, nil
}
