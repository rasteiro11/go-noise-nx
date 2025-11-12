package noise_sv2

// AEADMacLen is the size of the MAC for supported AEAD algorithms.
const AEADMacLen = 16

// NoiseFrameHeaderSize is the size of the Noise protocol frame header in bytes.
const NoiseFrameHeaderSize = 2

// SignatureNoiseMessageSize is the size in bytes of the SIGNATURE_NOISE_MESSAGE
// (version[2] | valid_from[4] | not_valid_after[4] | schnorr_sig[64]).
const SignatureNoiseMessageSize = 74

// EncryptedSignatureNoiseMessageSize is SignatureNoiseMessageSize + MAC.
const EncryptedSignatureNoiseMessageSize = SignatureNoiseMessageSize + AEADMacLen

// EllSwiftEncodingSize is the size of ElligatorSwift-encoded X-only pubkey.
// NOTE: ElligatorSwift encoding is not implemented in this Go port yet.
const EllSwiftEncodingSize = 64

// EncryptedEllSwiftEncodingSize is EllSwiftEncodingSize + MAC.
const EncryptedEllSwiftEncodingSize = EllSwiftEncodingSize + AEADMacLen

// InitiatorExpectedHandshakeMessageSize matches the Rust constant for Act1 payload size.
const InitiatorExpectedHandshakeMessageSize = EllSwiftEncodingSize + EncryptedEllSwiftEncodingSize + EncryptedSignatureNoiseMessageSize

// NoiseHashedProtocolNameChaCha is the hashed protocol name for NX with ChaChaPoly.
var NoiseHashedProtocolNameChaCha = [32]byte{46, 180, 120, 129, 32, 142, 158, 238, 31, 102, 159, 103, 198, 110, 231, 14, 169, 234, 136, 9, 13, 80, 63, 232, 48, 220, 75, 200, 62, 41, 191, 16}
