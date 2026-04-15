package scopetoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sync"
)

// Keyring is a small (current, prev) Ed25519 key pair set used by an
// Issuer to support graceful rotation. The verifier accepts BOTH kids
// during the rotation window.
type Keyring struct {
	mu         sync.RWMutex
	current    ed25519.PrivateKey
	currentKid string
	prev       ed25519.PrivateKey
	prevKid    string
}

// NewKeyringFromEntropy generates a fresh keypair via crypto/rand. Used
// in tests and as the cmd/aifw fallback when no on-disk keyring exists.
func NewKeyringFromEntropy() (*Keyring, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Keyring{current: priv, currentKid: kidForPub(pub)}, nil
}

// Rotate shifts current → prev and installs newPriv as current.
func (k *Keyring) Rotate(newPriv ed25519.PrivateKey) error {
	if len(newPriv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: bad key size", ErrKeyringInvalid)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.prev = k.current
	k.prevKid = k.currentKid
	k.current = newPriv
	k.currentKid = kidForPub(newPriv.Public().(ed25519.PublicKey))
	return nil
}

// Current returns the active signing key + its kid.
func (k *Keyring) Current() (ed25519.PrivateKey, string) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.current, k.currentKid
}

// Verifier returns the public key registered under kid, or false if unknown.
func (k *Keyring) Verifier(kid string) (ed25519.PublicKey, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if kid == k.currentKid {
		return k.current.Public().(ed25519.PublicKey), true
	}
	if k.prevKid != "" && kid == k.prevKid {
		return k.prev.Public().(ed25519.PublicKey), true
	}
	return nil, false
}

// PublicKeys returns the active set of (kid → public key) pairs for the JWKS.
func (k *Keyring) PublicKeys() map[string]ed25519.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	out := map[string]ed25519.PublicKey{
		k.currentKid: k.current.Public().(ed25519.PublicKey),
	}
	if k.prevKid != "" {
		out[k.prevKid] = k.prev.Public().(ed25519.PublicKey)
	}
	return out
}

// kidForPub returns the first 16 hex chars of SHA-256(SPKI(pub)).
func kidForPub(pub ed25519.PublicKey) string {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		// Fall back to the raw 32-byte public key hashed.
		spki = []byte(pub)
	}
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])[:16]
}
