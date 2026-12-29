package version

import (
	"path/filepath"
	"testing"

	"github.com/bonjoski/kit/buildinfo"
)

func TestVersion_Format(t *testing.T) {
	if Version == "" {
		t.Fatalf("expected non-empty Version")
	}
	if err := buildinfo.CheckVersionFile(filepath.Join("..", "..", "VERSION"), Version); err != nil {
		t.Fatalf("VERSION mismatch: %v", err)
	}
}
