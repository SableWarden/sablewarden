package decoy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPanelPath(t *testing.T) {
	seen := map[string]bool{}
	for range 40 {
		dir := t.TempDir()
		p, err := PanelPath(dir)
		if err != nil || !panelPath.MatchString(p) {
			t.Fatalf("%q %v", p, err)
		}
		os.WriteFile(filepath.Join(dir, "canary.key"), make([]byte, 32), 0o600)
		if again, err := PanelPath(dir); err != nil || again != p {
			t.Fatalf("%q became %q after a restart: %v", p, again, err)
		}
		seen[p] = true
	}
	if len(seen) < 25 {
		t.Errorf("only %d paths in 40 installations", len(seen))
	}

	dir := t.TempDir() // installed before paths were chosen
	os.WriteFile(filepath.Join(dir, "canary.key"), make([]byte, 32), 0o600)
	if p, err := PanelPath(dir); err != nil || p != OldPanelPath {
		t.Errorf("an old installation moved to %q: %v", p, err)
	}
	os.WriteFile(filepath.Join(dir, "panel_path"), []byte("/\n"), 0o600)
	if p, err := PanelPath(dir); err == nil {
		t.Errorf("accepted the damaged path %q", p)
	}
}
