package decoy

// Shared returns the lists that the Worker for Cloudflare needs too.
func Shared() any {
	type fake struct {
		Path        string `json:"path"`
		Anywhere    bool   `json:"anywhere"`
		ContentType string `json:"type"`
		Text        string `json:"text"`
	}
	list := func(files []file) (out []fake) {
		for _, f := range files {
			out = append(out, fake{f.path, f.anywhere, f.contentType, f.text})
		}
		return out
	}
	var more []file
	for _, x := range catalog {
		more = append(more, x.file())
	}
	return map[string]any{"defaults": list(defaults), "catalog": list(more), "panel": panelHTML, "words": vocabulary, "env": envParts, "path": pathWords}
}
