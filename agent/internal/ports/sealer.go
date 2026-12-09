package ports

// SecretSealer protects private material at rest. Seal returns an opaque blob
// that only this host can Open (DPAPI machine scope on Windows). entropy binds
// the blob to extra context, such as the agent install id: Open with other
// entropy fails. Neither plain text nor entropy is retained.
type SecretSealer interface {
	Seal(plain, entropy []byte) ([]byte, error)
	Open(sealed, entropy []byte) ([]byte, error)
}
