package python

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"encrypinv/internal/core/observe"
)

type notebookCell struct {
	CellType string          `json:"cell_type"`
	Source   json.RawMessage `json:"source"`
}

type notebookDoc struct {
	Cells    []json.RawMessage `json:"cells"`
	Metadata struct {
		LanguageInfo struct {
			Name string `json:"name"`
		} `json:"language_info"`
		KernelSpec struct {
			Language string `json:"language"`
		} `json:"kernelspec"`
	} `json:"metadata"`
}

// readNotebook parses only executable cells. It never executes cell content.
func readNotebook(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	var doc notebookDoc
	if err := json.Unmarshal(f.Content, &doc); err != nil {
		return nil, fmt.Errorf("notebook: %w", err)
	}
	language := doc.Metadata.LanguageInfo.Name
	if language == "" {
		language = doc.Metadata.KernelSpec.Language
	}
	if language != "" && !strings.EqualFold(language, "python") {
		return nil, nil
	}
	var out []observe.Observation
	searchAt := 0
	for _, rawCell := range doc.Cells {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var c notebookCell
		if err := json.Unmarshal(rawCell, &c); err != nil {
			return nil, fmt.Errorf("notebook cell: %w", err)
		}
		cellStart := searchAt
		if i := bytes.Index(f.Content[searchAt:], rawCell); i >= 0 {
			cellStart += i
			searchAt = cellStart + len(rawCell)
		}
		if c.CellType != "code" {
			continue
		}
		var parts []string
		if len(c.Source) > 0 && c.Source[0] == '"' {
			var s string
			if err := json.Unmarshal(c.Source, &s); err != nil {
				return nil, fmt.Errorf("notebook source: %w", err)
			}
			parts = []string{s}
		} else if err := json.Unmarshal(c.Source, &parts); err != nil {
			return nil, fmt.Errorf("notebook source: %w", err)
		}
		var src strings.Builder
		for _, part := range parts {
			src.WriteString(part)
		}
		parsed, err := readPython(ctx, observe.File{Path: f.Path, Lang: f.Lang, Content: []byte(src.String())})
		if err != nil {
			return nil, err
		}
		// JSON escapes code newlines, so anchor observations to the source
		// field's physical line in the notebook file.
		if i := bytes.Index(rawCell, []byte(`"source"`)); i >= 0 {
			cellStart += i
		}
		line := 1 + bytes.Count(f.Content[:cellStart], []byte{'\n'})
		for _, o := range parsed {
			o.Line = line
			o.Col = 0
			out = append(out, o)
		}
	}
	observe.Sort(out)
	return out, nil
}
