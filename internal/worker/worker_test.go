package worker

import (
	"bytes"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "write the files of the Worker again")

func TestWorkerHasTheSameLists(t *testing.T) {
	for name, want := range map[string][]byte{"src/data.js": Data(), "test/examples.json": Examples()} {
		file := "../../hosting/cloudflare-worker/" + name
		if *update {
			if err := os.WriteFile(file, want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if have, err := os.ReadFile(file); err != nil || !bytes.Equal(have, want) {
			t.Errorf("%s is out of date, run: go test ./internal/worker -update", name)
		}
	}
}
