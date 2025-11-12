# noise_sv2 (Go port)

A focused Go translation of key parts of the `noise-sv2` Rust crate using Go's standard library and btcsuite for secp256k1 + Schnorr.

What is included:
- AEAD abstraction with ChaCha20-Poly1305 (x/crypto) and AES-256-GCM
- Cipher state (key + nonce) with 96-bit nonce encoding (32 zero bits || 64-bit LE counter)
- HKDF/HMAC utilities (Noise-style)
- SignatureNoiseMessage with BIP-340 Schnorr Sign/Verify using btcsuite
- Minimal Initiator and Responder scaffolding and a NoiseCodec wrapper

What is not yet included:
- Full Noise NX handshake message flow framing. (ElligatorSwift encoding now supported via btcsuite ellswift helpers.)

## Usage sketch

```go
encState, _ := noise_sv2.NewCipherStateChaCha([32]byte{1})
decState, _ := noise_sv2.NewCipherStateChaCha([32]byte{1})
codec := noise_sv2.NewNoiseCodec(noise_sv2.NewGenericCipher(encState), noise_sv2.NewGenericCipher(decState))
ct, _ := codec.Encrypt([]byte("hello"))
pt, _ := codec.Decrypt(ct)

// ElligatorSwift ephemeral key generation & shared secret
init, _ := noise_sv2.NewInitiator()
respStatic, _ := btcec.NewPrivateKey()
respAuth, _ := btcec.NewPrivateKey()
resp, _ := noise_sv2.NewResponder(respStatic, respAuth)
shared1, _ := init.ECDHWithEllSwift(resp.EllSwift)
shared2, _ := resp.ECDHWithEllSwift(init.EllSwift)
// shared1 == shared2
```

## Dependencies
- golang.org/x/crypto (ChaCha20-Poly1305)
- github.com/btcsuite/btcd/btcec/v2 and /schnorr (BIP-340) and /ellswift
