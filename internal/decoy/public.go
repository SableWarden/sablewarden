package decoy

import "strings"

// Public returns the name of a decoy that is the same in every installation, so it may be
// shown to strangers. It is empty for the decoy panel and for everything else.
func Public(path string) string {
	path = strings.TrimRight(path, "/")
	if f, ok := gaps[strings.ToLower(path)]; ok {
		return f.path
	}
	if x, ok := lookup(path); ok {
		return x.Path
	}
	for _, f := range defaults {
		if path == f.path || f.anywhere && strings.HasSuffix(path, f.path) {
			return f.path // without the directory, which may be a real one
		}
	}
	return ""
}
