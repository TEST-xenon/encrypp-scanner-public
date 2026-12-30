// Package manifest reads the dependency names a build or package manifest
// states. lang.ManifestFor names the files and the parser each one needs.
package manifest

import (
	"context"
	"path"
	"regexp"
	"strings"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }

// requirement is one PEP 508 line: a name, optional extras, an optional version
// and an optional marker or comment. Options (-r, -e) and URLs do not match.
var requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:\[[^\]]*\])?\s*(?:(?:===|==|>=|<=|~=|!=|>|<)\s*([^;#]*[^;#\s]))?\s*(?:[;#].*)?$`)

// collector turns the dependencies a parser finds into observations.
type collector struct {
	file observe.File
	li   *lines.LineIndex
	seen map[dependencyAt]bool
	out  []observe.Observation
}

type dependencyAt struct {
	line, col int
	name      string
}

// add records a dependency at a line and column.
func (c *collector) add(line, col int, name, version, raw string) {
	if name == "" {
		return
	}
	at := dependencyAt{line, col, observe.Sanitize(name)}
	if c.seen[at] {
		return
	}
	c.seen[at] = true
	o := c.file.New(observe.KindDependency, line, col)
	o.Symbol = observe.Sanitize(name)
	o.Value = observe.Sanitize(version)
	o.Raw = observe.ClipRaw(raw)
	c.out = append(c.out, o)
}

// at records a dependency at a byte offset of the content.
func (c *collector) at(offset int, name, version string) {
	line, col := c.li.Position(offset)
	c.add(line, col, name, version, string(c.li.Text(line)))
}

var parsers = map[string]func(*collector, lang.Manifest){
	lang.SyntaxXML:          readXML,
	lang.SyntaxTOML:         readTOML,
	lang.SyntaxJSON:         readJSON,
	lang.SyntaxRequirements: readRequirements,
	lang.SyntaxModuleLines:  readModules,
	lang.SyntaxLiteralCalls: readLiteralCalls,
}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, ok := lang.ManifestFor(strings.ToLower(path.Base(f.Path)))
	if !ok || m.State != lang.ManifestRead {
		return nil, nil
	}
	parse := parsers[m.Syntax]
	if parse == nil {
		return nil, nil
	}
	c := &collector{file: f, li: lines.NewLineIndex(f.Content), seen: map[dependencyAt]bool{}}
	parse(c, m)
	observe.Sort(c.out)
	return c.out, nil
}

func readModules(c *collector, _ lang.Manifest) {
	for n := 1; n <= c.li.Count(); n++ {
		raw := strings.TrimSpace(string(c.li.Text(n)))
		if strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "module ") || strings.HasPrefix(raw, "go ") {
			continue
		}
		raw = strings.TrimPrefix(raw, "require ")
		p := strings.Fields(raw)
		if len(p) >= 2 && strings.Contains(p[0], "/") {
			c.add(n, 1, p[0], p[1], raw)
		}
	}
}

func readRequirements(c *collector, _ lang.Manifest) {
	for n := 1; n <= c.li.Count(); n++ {
		raw := strings.TrimSpace(strings.TrimPrefix(string(c.li.Text(n)), "\ufeff"))
		if strings.HasPrefix(raw, "#") {
			continue
		}
		if m := requirement.FindStringSubmatch(raw); m != nil {
			c.add(n, 1, m[1], m[2], raw)
		}
	}
}
