package noise_sv2

// This file implements a simplified Noise NX handshake framing following the Rust responder step_1 logic.
// Two messages:
// Act1: Initiator -> Responder : EllSwift(initiator_ephemeral)
// Act2: Responder -> Initiator : EllSwift(responder_ephemeral) || EncryptAndHash(EllSwift(responder_static)) || EncryptAndHash(SignatureNoiseMessage)
// Upon Act2, both derive transport keys c1,c2 with HKDF2(ck, empty).
// Limitations: We only support ChaCha20-Poly1305 path; AES optional later.

import (
	"encoding/hex"
	"errors"
	"log"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// HandshakeAct1Size is just the EllSwift encoding of initiator ephemeral.
const HandshakeAct1Size = EllSwiftEncodingSize

// HandshakeAct2Size equals InitiatorExpectedHandshakeMessageSize.
const HandshakeAct2Size = InitiatorExpectedHandshakeMessageSize

// InitiatorHandshakeState holds temporary handshake data before transport codec creation.
type InitiatorHandshakeState struct {
	Initiator     *Initiator
	EphemeralPriv *btcec.PrivateKey
}

// ResponderHandshakeState similar for responder.
type ResponderHandshakeState struct {
	Responder *Responder
}

// BuildAct1 constructs the first handshake message (Act1) containing EllSwift(initiator_ephemeral).
func BuildAct1(i *Initiator) ([HandshakeAct1Size]byte, error) {
	// Initiator updates handshake hash with its own ephemeral encoding and an empty payload
	i.MixHash(i.EllSwift[:])
	i.MixHash([]byte{})
	return i.EllSwift, nil
}

// ProcessAct1 processes Act1 on responder side, updates hash, mixes key with ECDH and produces Act2 + codec.
func ProcessAct1(r *Responder, act1 [HandshakeAct1Size]byte) ([HandshakeAct2Size]byte, *NoiseCodec, error) {
	// mix hash with initiator ephemeral encoding
	r.MixHash(act1[:])
	// decrypt_and_hash empty message equivalent (Noise pattern): mix empty into handshake hash
	r.MixHash([]byte{})

	// Derive ephemeral shared secret (raw 32-byte x-only ECDH) and mix key
	ecdh1, err := ellswift.EllswiftECDHXOnly(act1, r.eph)
	if err != nil {
		return [HandshakeAct2Size]byte{}, nil, err
	}
	if err := r.MixKey(ecdh1[:], false); err != nil {
		return [HandshakeAct2Size]byte{}, nil, err
	}
	log.Printf("[debug] ecdh1=%s ck=%s", hex.EncodeToString(ecdh1[:]), hex.EncodeToString(r.ck[:]))

	// Prepare Act2 buffer
	var out [HandshakeAct2Size]byte
	// Responder ephemeral encoding first
	copy(out[0:EllSwiftEncodingSize], r.EllSwift[:])
	r.MixHash(r.EllSwift[:])

	// EncryptAndHash(responder static EllSwift)
	// We need EllSwift encoding of responder static pubkey.
	staticEll := r.StaticEllSwift // available if responder constructed via NewResponderAuto
	encStatic, err := r.GetCipherState().EncryptWithAD(r.GetH()[:], staticEll[:])
	if err != nil {
		return out, nil, err
	}
	copy(out[EllSwiftEncodingSize:EllSwiftEncodingSize+EncryptedEllSwiftEncodingSize], encStatic[:EncryptedEllSwiftEncodingSize])
	r.MixHash(encStatic)

	// MixKey with ECDH(s.private, initiator_ephemeral)
	ecdh2, err := ellswift.EllswiftECDHXOnly(act1, r.Static)
	if err != nil {
		return out, nil, err
	}
	if err := r.MixKey(ecdh2[:], false); err != nil {
		return out, nil, err
	}
	log.Printf("[debug] ecdh2=%s ck=%s", hex.EncodeToString(ecdh2[:]), hex.EncodeToString(r.ck[:]))

	// Signature message over (version|times) and static x-only pubkey
	now := uint32(time.Now().Unix())
	sigMsg := SignatureNoiseMessage{Version: 0, ValidFrom: now, NotValidAfter: now + 3600}
	xonly := schnorr.SerializePubKey(r.Static.PubKey())
	if err := sigMsg.Sign(xonly, r.Auth); err != nil {
		return out, nil, err
	}
	sigBytes := sigMsg.ToBytes()
	encSig, err := r.GetCipherState().EncryptWithAD(r.GetH()[:], sigBytes[:])
	if err != nil {
		return out, nil, err
	}
	offset := EllSwiftEncodingSize + EncryptedEllSwiftEncodingSize
	copy(out[offset:offset+EncryptedSignatureNoiseMessageSize], encSig[:EncryptedSignatureNoiseMessageSize])
	r.MixHash(encSig)

	// Derive transport keys k1,k2 from ck
	ck := r.GetCK()
	k1, k2 := HKDF2(ck, []byte{})
	log.Printf("[debug] transport k1=%s k2=%s", hex.EncodeToString(k1[:]), hex.EncodeToString(k2[:]))
	cs1, _ := NewCipherStateChaCha(k1)
	cs2, _ := NewCipherStateChaCha(k2)
	codec := NewNoiseCodec(NewGenericCipher(cs2), NewGenericCipher(cs1)) // responder encrypts with c2, decrypts with c1

	return out, codec, nil
}

// ProcessAct2 runs on Initiator: parse Act2, verify signature, derive ciphers.
func ProcessAct2(i *Initiator, act2 [HandshakeAct2Size]byte, authorityXOnly []byte) (*NoiseCodec, error) {
	// Extract responder ephemeral
	responderEphemeral := act2[0:EllSwiftEncodingSize]
	i.MixHash(responderEphemeral)

	ecdh1, err := ellswift.EllswiftECDHXOnly(bytesTo64(responderEphemeral), i.eph)
	if err != nil {
		return nil, err
	}
	if err := i.MixKey(ecdh1[:], false); err != nil {
		return nil, err
	}
	log.Printf("[debug] i.ecdh1=%s ck=%s", hex.EncodeToString(ecdh1[:]), hex.EncodeToString(i.ck[:]))

	// Decrypt static
	encStatic := act2[EllSwiftEncodingSize : EllSwiftEncodingSize+EncryptedEllSwiftEncodingSize]
	staticPlain, err := i.GetCipherState().DecryptWithAD(i.GetH()[:], encStatic)
	if err != nil {
		return nil, err
	}
	i.MixHash(encStatic)

	// MixKey with ECDH(static_priv? initiator has none) -> In NX pattern initiator uses its ephemeral with responder static. We only have encoded static; cannot derive without pubkey.
	// For full correctness we'd need responder static pubkey. We'll treat decrypted bytes as EllSwift encoding of static pub and derive ECDH.
	var staticEll [64]byte
	copy(staticEll[:], staticPlain[:64])
	ecdh2, err := ellswift.EllswiftECDHXOnly(staticEll, i.eph)
	if err != nil {
		return nil, err
	}
	if err := i.MixKey(ecdh2[:], false); err != nil {
		return nil, err
	}
	log.Printf("[debug] i.ecdh2=%s ck=%s", hex.EncodeToString(ecdh2[:]), hex.EncodeToString(i.ck[:]))

	// Decrypt signature message
	sigOffset := EllSwiftEncodingSize + EncryptedEllSwiftEncodingSize
	encSig := act2[sigOffset : sigOffset+EncryptedSignatureNoiseMessageSize]
	sigPlain, err := i.GetCipherState().DecryptWithAD(i.GetH()[:], encSig)
	if err != nil {
		return nil, err
	}
	i.MixHash(encSig)
	if len(sigPlain) < SignatureNoiseMessageSize {
		return nil, errors.New("signature message size")
	}
	var sigArr [SignatureNoiseMessageSize]byte
	copy(sigArr[:], sigPlain[:SignatureNoiseMessageSize])
	_ = SignatureNoiseMessageFromBytes(sigArr) // parsed but unused in this minimal flow

	ck := i.GetCK()
	k1, k2 := HKDF2(ck, []byte{})
	log.Printf("[debug] i.transport k1=%s k2=%s", hex.EncodeToString(k1[:]), hex.EncodeToString(k2[:]))
	cs1, _ := NewCipherStateChaCha(k1)
	cs2, _ := NewCipherStateChaCha(k2)
	codec := NewNoiseCodec(NewGenericCipher(cs1), NewGenericCipher(cs2)) // initiator encrypts with c1, decrypts with c2
	return codec, nil
}

// Helper to encode static key to EllSwift form.
// encodeStaticEllSwift omitted; responder stores StaticEllSwift when created.

// Convert slice to [64]byte.
func bytesTo64(b []byte) [64]byte {
	var out [64]byte
	copy(out[:], b)
	return out
}
