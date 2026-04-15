// Package cache implements the Slice-3 verdict cache (in-process LRU +
// TTL) keyed by the length-prefixed SHA-256 defined in plan §10.
package cache

import (
	"crypto/sha256"
	"encoding/binary"
)

// Key returns the SHA-256 cache key over the canonical length-prefixed
// concatenation of (tenant, policyVersion, catalogVersion, roleID,
// rulesVersion, normalized). The length prefix is a fixed 4-byte
// big-endian uint32 which prevents cross-field boundary collisions.
func Key(tenant, policyVersion, catalogVersion, roleID, rulesVersion string, normalized []byte) [32]byte {
	h := sha256.New()
	writeLP(h, []byte(tenant))
	writeLP(h, []byte(policyVersion))
	writeLP(h, []byte(catalogVersion))
	writeLP(h, []byte(roleID))
	writeLP(h, []byte(rulesVersion))
	writeLP(h, normalized)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeLP(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lp [4]byte
	binary.BigEndian.PutUint32(lp[:], uint32(len(b)))
	_, _ = h.Write(lp[:])
	_, _ = h.Write(b)
}
