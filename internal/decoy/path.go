package decoy

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// OldPanelPath was the path of the fake panel in every installation up to version 0.8.
const OldPanelPath = "/internal/legacy-admin"

var pathWords = [3][]string{
	{"internal", "private", "staff", "ops", "intranet", "backoffice", "corp", "team", "tools", "system"},
	{"old", "legacy", "previous", "temp", "backup", "archived", "classic", "spare", "former", "interim"},
	{"admin", "panel", "console", "dashboard", "manager", "login", "portal", "control", "cms", "office"},
}

var panelPath = regexp.MustCompile(`^(/[a-z0-9-]+)+$`)

// PanelPath returns the path of the fake panel when the owner has not chosen one. A new
// installation gets a path of its own, because attackers can read this repository. It is
// kept in dir. An installation that already runs keeps the old path. Call it before
// canary.LoadSecret, whose file tells the two apart.
func PanelPath(dir string) (string, error) {
	file := filepath.Join(dir, "panel_path")
	b, err := os.ReadFile(file)
	if err == nil {
		p := strings.TrimSpace(string(b))
		if !panelPath.MatchString(p) {
			return "", fmt.Errorf("%s is damaged: expected a path such as /internal/old-panel", file)
		}
		return p, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "canary.key")); err == nil {
		return OldPanelPath, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	// Two words in the second part, so that it hardly ever hides a real page.
	p := "/" + word(pathWords[0]...) + "/" + word(pathWords[1]...) + "-" + word(pathWords[2]...)
	return p, os.WriteFile(file, []byte(p+"\n"), 0o600)
}

func word(options ...string) string {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(options))))
	if err != nil {
		panic(err) // never happens, see crypto/rand
	}
	return options[n.Int64()]
}
