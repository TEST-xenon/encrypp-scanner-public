package core_test

import "testing"

func TestGapNotebookCodeCells(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"positive.ipynb": `{"cells":[{"cell_type":"code","source":["import hashlib\n","hashlib.sha1(b'x')\n"]}],"nbformat":4,"metadata":{},"nbformat_minor":5}`,
		"markdown.ipynb": `{"cells":[{"cell_type":"markdown","source":["import hashlib\n","hashlib.sha1(b'x')\n"]}],"nbformat":4,"metadata":{},"nbformat_minor":5}`,
		"text.ipynb":     `{"cells":[{"cell_type":"code","source":["text = 'hashlib.sha1(b\\\"x\\\")'\n"]}],"nbformat":4,"metadata":{},"nbformat_minor":5}`,
		"julia.ipynb":    `{"cells":[{"cell_type":"code","source":["import hashlib\n","hashlib.sha1(b'x')\n"]}],"nbformat":4,"metadata":{"language_info":{"name":"julia"}},"nbformat_minor":5}`,
	}
	res := manifestRun(t, scanengTree(t, files))
	positive := 0
	for _, f := range res.Document.Findings {
		if f.File == "positive.ipynb" && f.Algorithm == "SHA-1" {
			positive++
		}
		if f.File == "markdown.ipynb" || f.File == "text.ipynb" || f.File == "julia.ipynb" {
			t.Fatalf("notebook near miss reported: %+v", f)
		}
	}
	if positive != 1 {
		t.Fatalf("want one SHA-1 code-cell finding, got %d: %+v", positive, res.Document.Findings)
	}
}
