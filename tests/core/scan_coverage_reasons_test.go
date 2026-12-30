package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// A file that was read and gave nothing says why; an empty source file or an
// empty manifest that was parsed is not a gap.
func TestScanengCoverageReasons(t *testing.T) {
	t.Parallel()
	dir := scanengTree(t, map[string]string{
		"Cargo.lock":      "[[package]]\nname = \"ring\"\n",
		"CMakeLists.txt":  "find_package(OpenSSL)\n",
		"broken.key":      "not a key\n",
		"empty.key":       "",
		"web.config":      "<configuration/>\n",
		"data.xml":        "<a/>\n",
		"pom.xml":         "<project/>\n",
		"App.csproj":      "<Project/>\n",
		"pkg/__init__.py": "",
	})
	res := manifestRun(t, dir)
	want := map[string]string{
		"Cargo.lock":      "partial lock-file-not-read",
		"CMakeLists.txt":  "partial manifest-format-not-read",
		"broken.key":      "partial no-key-material-recognised",
		"empty.key":       "read ",
		"web.config":      "partial xml-structure-not-read",
		"data.xml":        "partial xml-structure-not-read",
		"pom.xml":         "read ",
		"App.csproj":      "read ",
		"pkg/__init__.py": "read ",
	}
	for _, f := range res.Document.CoverageFiles {
		if got := f.Status + " " + f.Reason; got != want[f.File] {
			t.Errorf("%s: got %q, want %q", f.File, got, want[f.File])
		}
		delete(want, f.File)
	}
	if len(want) != 0 {
		t.Errorf("files not listed: %v", want)
	}
	if len(res.Document.Coverage) != 5 {
		t.Errorf("gaps = %d, want 5: %+v", len(res.Document.Coverage), res.Document.Coverage)
	}
}

// manifestRun scans with the embedded knowledge base and the default readers.
func manifestRun(t *testing.T, dir string) *scan.Result {
	t.Helper()
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	return res
}
