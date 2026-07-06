package migrate

import (
	"io/fs"
	"strconv"
	"strings"
	"testing"
)

// TestMaxKnownVersionMatchesEmbeddedMigrations guards the classic half-fix:
// adding a migration file without bumping MaxKnownVersion makes the daemon
// apply the new migration and then, on the next line, refuse to start against
// its own freshly-migrated schema (store.ErrSchemaTooNew). The pin must equal
// the highest embedded migration number.
func TestMaxKnownVersionMatchesEmbeddedMigrations(t *testing.T) {
	entries, err := fs.ReadDir(FS(), "sql")
	if err != nil {
		t.Fatalf("read embedded sql dir: %v", err)
	}
	highest := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		idx := strings.IndexByte(name, '_')
		if idx <= 0 {
			t.Fatalf("migration %q has no NNNN_ numeric prefix", name)
		}
		n, err := strconv.Atoi(name[:idx])
		if err != nil {
			t.Fatalf("migration %q has non-numeric prefix: %v", name, err)
		}
		if n > highest {
			highest = n
		}
	}
	if highest == 0 {
		t.Fatal("no embedded migrations found")
	}
	if highest != MaxKnownVersion {
		t.Fatalf("MaxKnownVersion = %d but highest embedded migration is %d — bump the constant in versionpin.go",
			MaxKnownVersion, highest)
	}
}
