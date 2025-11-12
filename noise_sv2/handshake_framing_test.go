package noise_sv2

import (
"testing"
"github.com/btcsuite/btcd/btcec/v2"
)

// TestFullHandshakeNX performs a simplified NX flow using EllSwift encodings.
func TestFullHandshakeNX(t *testing.T) {
	// Authority key (responder)
	auth, _ := btcec.NewPrivateKey()
	// Responder with auto static (EllSwift available)
	resp, err := NewResponderAuto(auth)
	if err != nil { t.Fatalf("responder auto: %v", err) }
	// Initiator
	init, err := NewInitiator()
	if err != nil { t.Fatalf("initiator: %v", err) }
	// Act1
	act1, err := BuildAct1(init)
	if err != nil { t.Fatalf("act1 build: %v", err) }
	// Responder processes Act1 -> Act2 + codecR
	act2, codecR, err := ProcessAct1(resp, act1)
	if err != nil { t.Fatalf("process act1: %v", err) }
	if len(act2) != InitiatorExpectedHandshakeMessageSize { t.Fatalf("act2 size mismatch") }
	// Initiator processes Act2 -> codecI
	codecI, err := ProcessAct2(init, act2, nil)
	if err != nil { t.Fatalf("process act2: %v", err) }
	// Transport encryption consistency test
	msg := []byte("ping")
	ct, err := codecI.Encrypt(msg)
	if err != nil { t.Fatalf("encrypt initiator: %v", err) }
	pt, err := codecR.Decrypt(ct)
	if err != nil { t.Fatalf("decrypt responder: %v", err) }
	if string(pt) != "ping" { t.Fatalf("expected ping got %s", string(pt)) }
}
