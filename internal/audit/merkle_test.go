package audit

import (
	"bytes"
	"testing"
)

func TestMerkleRoot_SingleRecord(t *testing.T) {
	records := buildChain(1, "acme")
	root := ComputeMerkleRoot(records)
	if len(root) != 32 {
		t.Fatalf("expected 32-byte root, got %d bytes", len(root))
	}
}

func TestMerkleRoot_PowerOfTwo(t *testing.T) {
	records := buildChain(4, "acme")
	root := ComputeMerkleRoot(records)
	if len(root) != 32 {
		t.Fatalf("expected 32-byte root, got %d bytes", len(root))
	}
}

func TestMerkleRoot_OddCount(t *testing.T) {
	records := buildChain(5, "acme")
	root := ComputeMerkleRoot(records)
	if len(root) != 32 {
		t.Fatalf("expected 32-byte root, got %d bytes", len(root))
	}
}

func TestMerkleRoot_Deterministic(t *testing.T) {
	records := buildChain(6, "acme")
	root1 := ComputeMerkleRoot(records)
	root2 := ComputeMerkleRoot(records)
	if !bytes.Equal(root1, root2) {
		t.Fatal("expected same root for same input, got different roots")
	}
}

func TestMerkleRoot_DiffersOnTamper(t *testing.T) {
	records := buildChain(4, "acme")
	root1 := ComputeMerkleRoot(records)

	// Tamper one record's ThisHash
	records[1].ThisHash[0] ^= 0xFF

	root2 := ComputeMerkleRoot(records)
	if bytes.Equal(root1, root2) {
		t.Fatal("expected different root after tamper, got same root")
	}
}

func TestMerkleRoot_Empty(t *testing.T) {
	root := ComputeMerkleRoot(nil)
	if root != nil {
		t.Fatalf("expected nil for empty input, got %x", root)
	}
}
