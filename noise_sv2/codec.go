package noise_sv2

// NoiseCodec holds two GenericCipher instances for encrypt/decrypt directions.
type NoiseCodec struct {
	encryptor *GenericCipher
	decryptor *GenericCipher
}

func NewNoiseCodec(enc, dec *GenericCipher) *NoiseCodec {
	return &NoiseCodec{encryptor: enc, decryptor: dec}
}

func (c *NoiseCodec) Encrypt(msg []byte) ([]byte, error) { return c.encryptor.Encrypt(msg) }
func (c *NoiseCodec) Decrypt(msg []byte) ([]byte, error) { return c.decryptor.Decrypt(msg) }
