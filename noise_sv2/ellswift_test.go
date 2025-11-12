package noise_sv2

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func TestEllSwiftECDH(t *testing.T) {
	init, err := NewInitiator()
	if err != nil {
		t.Fatalf("init error: %v", err)
	}
	respStatic, _ := btcec.NewPrivateKey()
	respAuth, _ := btcec.NewPrivateKey()
	resp, err := NewResponder(respStatic, respAuth)
	if err != nil {
		t.Fatalf("resp error: %v", err)
	}
	ss1, err := init.ECDHWithEllSwift(resp.EllSwift)
	if err != nil {
		t.Fatalf("ecdh1: %v", err)
	}
	ss2, err := resp.ECDHWithEllSwift(init.EllSwift)
	if err != nil {
		t.Fatalf("ecdh2: %v", err)
	}
	if !bytes.Equal(ss1[:], ss2[:]) {
		t.Fatalf("shared secrets differ")
	}
}
