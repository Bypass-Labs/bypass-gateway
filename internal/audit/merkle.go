package audit

import "crypto/sha256"

// ComputeMerkleRoot builds a Merkle tree from the ThisHash of each record
// and returns the 32-byte root hash. Returns nil for empty input.
//
// Tree construction: pair adjacent nodes and hash SHA-256(left || right).
// Odd nodes are hashed with themselves. Repeat until one root remains.
func ComputeMerkleRoot(records []Record) []byte {
	if len(records) == 0 {
		return nil
	}

	// Seed the first level with each record's stored hash.
	layer := make([][]byte, len(records))
	for i, r := range records {
		// Copy to avoid mutating the caller's data.
		h := make([]byte, len(r.ThisHash))
		copy(h, r.ThisHash)
		layer[i] = h
	}

	for len(layer) > 1 {
		next := make([][]byte, 0, (len(layer)+1)/2)
		for i := 0; i < len(layer); i += 2 {
			left := layer[i]
			var right []byte
			if i+1 < len(layer) {
				right = layer[i+1]
			} else {
				right = left // odd leaf: pair with itself
			}
			combined := sha256.Sum256(append(left, right...))
			next = append(next, combined[:])
		}
		layer = next
	}

	return layer[0]
}
