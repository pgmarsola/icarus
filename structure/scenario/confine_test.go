package scenario

import (
	"os"
	"path/filepath"
	"testing"
)

// A symlink inside the target folder that points outside it must never be
// read: the scan stays confined to the folder the operator configured.
func TestScanDoesNotFollowSymlinkOutsideRoot(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("password=outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "inside.txt"), []byte("password=inside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlinks not supported here: %v", err)
	}

	hits, err := scanForMarkers(root, []string{"password"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0] != "inside.txt" {
		t.Fatalf("scan escaped the target folder or missed the inside file: %v", hits)
	}
}

func TestScanRejectsEmptyRoot(t *testing.T) {
	if _, err := scanForMarkers("", []string{"x"}); err == nil {
		t.Fatal("expected an error for an empty root")
	}
}
