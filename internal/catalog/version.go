package catalog

import (
	"crypto/sha256"
	"encoding/hex"

	"gopkg.in/yaml.v3"
)

// computeHash produces a deterministic sha256 of the canonical YAML
// representation of the Catalog. The canonical form is obtained by marshaling
// the struct with yaml.Marshal (which uses struct field order, a stable
// ordering). Returns the first 16 hex chars (sha256-short) and the full hash.
func computeHash(c *Catalog) (string, [32]byte, error) {
	b, err := yaml.Marshal(c)
	if err != nil {
		return "", [32]byte{}, err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16], sum, nil
}
