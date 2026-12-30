package config

import (
	"context"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/shell"
)

// embeddedCommands reads command text supplied by a configuration scalar.
// BindingLang keeps the file's config identity for reader validation while
// allowing the scan pipeline to use shell bindings for these observations.
func (r Reader) embeddedCommands(ctx context.Context, f observe.File, value string, firstLine int) ([]observe.Observation, error) {
	if value == "" {
		return nil, nil
	}
	input := observe.File{Path: f.Path, Lang: shell.Lang, Content: []byte(value)}
	obs, err := shell.Reader{}.WithData(r.data).Read(ctx, input)
	if err != nil {
		return nil, err
	}
	for i := range obs {
		obs[i].Line += firstLine - 1
		obs[i].Lang = f.Lang
		obs[i].BindingLang = shell.Lang
		for j := range obs[i].Args {
			if obs[i].Args[j].Line > 0 {
				obs[i].Args[j].Line += firstLine - 1
			}
		}
	}
	return obs, nil
}

// yamlBlockText keeps source line boundaries while removing the common block
// indentation. Shell parsing then reports the original command line numbers.
func yamlBlockText(src []byte, headerLine int) string {
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(src), "\r\n", "\n"), "\r", "\n"), "\n")
	if headerLine < 1 || headerLine > len(lines) {
		return ""
	}
	header := len(lines[headerLine-1]) - len(strings.TrimLeft(lines[headerLine-1], " "))
	var block []string
	minIndent := -1
	for _, line := range lines[headerLine:] {
		if strings.TrimSpace(line) == "" {
			block = append(block, "")
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent <= header {
			break
		}
		if minIndent < 0 || indent < minIndent {
			minIndent = indent
		}
		block = append(block, line)
	}
	if minIndent < 0 {
		return ""
	}
	for i, line := range block {
		if len(line) >= minIndent {
			block[i] = line[minIndent:]
		}
	}
	return strings.Join(block, "\n")
}
