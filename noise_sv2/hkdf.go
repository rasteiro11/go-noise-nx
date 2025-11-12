package noise_sv2

import (
	"crypto/hmac"
	"crypto/sha256"
)

func hmacSHA256(key *[32]byte, data []byte) (out [32]byte) {
	h := hmac.New(sha256.New, key[:])
	h.Write(data)
	copy(out[:], h.Sum(nil))
	return
}

// HKDF2 performs the Noise-style HKDF producing two 32-byte outputs.
func HKDF2(chainingKey *[32]byte, inputKeyMaterial []byte) (out1, out2 [32]byte) {
	tmp := hmacSHA256(chainingKey, inputKeyMaterial)
	one := []byte{0x01}
	out1 = hmacSHA256(&tmp, one)
	concat := append(out1[:], 0x02)
	out2 = hmacSHA256(&tmp, concat)
	return
}

// HKDF3 produces three 32-byte outputs.
func HKDF3(chainingKey *[32]byte, inputKeyMaterial []byte) (out1, out2, out3 [32]byte) {
	tmp := hmacSHA256(chainingKey, inputKeyMaterial)
	one := []byte{0x01}
	out1 = hmacSHA256(&tmp, one)
	concat2 := append(out1[:], 0x02)
	out2 = hmacSHA256(&tmp, concat2)
	concat3 := append(append(out1[:], out2[:]...), 0x03)
	out3 = hmacSHA256(&tmp, concat3)
	return
}
