package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStageUsesSeparateFrontendAndPreservesReleaseFiles(t *testing.T) {
	base := t.TempDir()
	frontend := filepath.Join(base, "frontend", "oss-download-host", "public")
	for name, contents := range map[string]string{
		"index.html": "new page", "icon.svg": "new icon", "sample-report.json": "{}", "_headers": "new headers",
		"fonts/font.woff2": "font", "demo/poster.jpg": "poster",
	} {
		path := filepath.Join(frontend, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(base, "state")
	site := filepath.Join(state, "site")
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"release.json": "signed release", "index.html": "old page"} {
		if err := os.WriteFile(filepath.Join(site, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := app{cfg: config{State: state, FrontendDir: frontend}}
	staging, err := a.stage(filepath.Join(base, "scanner"), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"release.json": "signed release", "index.html": "new page", "fonts/font.woff2": "font", "demo/poster.jpg": "poster"} {
		got, err := os.ReadFile(filepath.Join(staging, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}
