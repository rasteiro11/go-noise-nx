package noise_sv2

import (
	"testing"
)

func TestCodecEncryptDecrypt(t *testing.T) {
	key := [32]byte{1, 2, 3}
	enc, _ := NewCipherStateChaCha(key)
	dec, _ := NewCipherStateChaCha(key)
	codec := NewNoiseCodec(NewGenericCipher(enc), NewGenericCipher(dec))
	ct, err := codec.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("encrypt error: %v", err)
	}
	pt, err := codec.Decrypt(ct)
	if err != nil {
		t.Fatalf("decrypt error: %v", err)
	}
	if string(pt) != "hello" {
		t.Fatalf("expected hello got %s", string(pt))
	}
}
