package manifest

import (
	"strings"

	"encrypinv/internal/core/lang"
)

// tomlString is one quoted value: its text, place and, inside an inline table,
// the key it belongs to.
type tomlString struct {
	key, text string
	line, col int
}

// tomlEntry is one key with its value, or a table header (no key).
type tomlEntry struct {
	table     []string
	key       []string
	line, col int
	values    []tomlString
}

// tomlKey splits a dotted key, honouring quoted parts.
func tomlKey(s string) []string {
	var parts []string
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				b.WriteByte(ch)
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '.':
			parts = append(parts, strings.TrimSpace(b.String()))
			b.Reset()
		default:
			b.WriteByte(ch)
		}
	}
	return append(parts, strings.TrimSpace(b.String()))
}

// tomlValue reads the part of a value on one line into the open entry and
// returns the bracket depth after it.
type tomlValue struct {
	depth int
	word  strings.Builder // the last bare word, a candidate inline-table key
	key   string
}

func (v *tomlValue) line(e *tomlEntry, raw string, from, n int) {
	for i := from; i < len(raw); i++ {
		switch ch := raw[i]; ch {
		case '#':
			return
		case '"', '\'':
			j := i + 1
			for j < len(raw) && raw[j] != ch {
				if ch == '"' && raw[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(raw) {
				return
			}
			e.values = append(e.values, tomlString{key: v.key, text: raw[i+1 : j], line: n, col: i + 2})
			i = j
		case '[':
			v.depth++
		case ']':
			v.depth--
		case '{':
			v.depth++
			v.key = ""
		case '}':
			v.depth--
			v.key = ""
		case '=':
			v.key = strings.TrimSpace(v.word.String())
			v.word.Reset()
		case ',':
			v.word.Reset()
		case ' ', '\t':
		default:
			if i > 0 && (raw[i-1] == ' ' || raw[i-1] == '\t') {
				v.word.Reset()
			}
			v.word.WriteByte(ch)
		}
	}
}

// tomlEntries splits a TOML file into headers and entries. It is tolerant: a
// line it does not understand is skipped.
func tomlEntries(c *collector) []tomlEntry {
	var out []tomlEntry
	var table []string
	var open *tomlEntry
	var val tomlValue
	long := "" // the closing quotes of a multi-line string being skipped
	for n := 1; n <= c.li.Count(); n++ {
		raw := string(c.li.Text(n))
		if long != "" {
			if strings.Contains(raw, long) {
				long = ""
			}
			continue
		}
		if open != nil {
			val.line(open, raw, 0, n)
			if val.depth <= 0 {
				out, open = append(out, *open), nil
			}
			continue
		}
		t := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
		if t == "" || t[0] == '#' {
			continue
		}
		if t[0] == '[' {
			if end := strings.IndexByte(t, ']'); end > 0 {
				table = tomlKey(strings.TrimLeft(t[:end], "["))
				out = append(out, tomlEntry{table: table, line: n, col: strings.IndexByte(raw, '[') + 1})
			}
			continue
		}
		eq := strings.IndexByte(raw, '=')
		if eq < 0 {
			continue
		}
		rest := strings.TrimSpace(raw[eq+1:])
		if quotes, ok := longQuote(rest); ok {
			if strings.Count(rest, quotes) < 2 {
				long = quotes
			}
			continue
		}
		e := tomlEntry{table: table, key: tomlKey(strings.TrimSpace(raw[:eq])), line: n, col: len(raw) - len(strings.TrimLeft(raw, " \t")) + 1}
		val = tomlValue{}
		val.line(&e, raw, eq+1, n)
		if val.depth > 0 {
			open = &e
			continue
		}
		out = append(out, e)
	}
	if open != nil {
		out = append(out, *open)
	}
	return out
}

func longQuote(s string) (string, bool) {
	for _, q := range []string{`"""`, `'''`} {
		if strings.HasPrefix(s, q) {
			return q, true
		}
	}
	return "", false
}

// scalar is the plain string value of an entry, or "".
func (e tomlEntry) scalar() string { return e.field("") }

func (e tomlEntry) field(key string) string {
	for _, v := range e.values {
		if v.key == key {
			return v.text
		}
	}
	return ""
}

func readTOML(c *collector, m lang.Manifest) {
	entries := tomlEntries(c)
	switch {
	case m.Ecosystem == lang.EcosystemCargo:
		tomlNamedTables(c, entries, cargoTable, "package")
	case m.Ecosystem == lang.EcosystemMaven:
		gradleCatalog(c, entries)
	default:
		pythonTOML(c, entries)
	}
}

// cargoTable reports how a table holds Cargo dependencies: its entries name
// them, or the table is one dependency named by its last part.
func cargoTable(table []string) (names, one bool) {
	n := len(table)
	if n > 0 && strings.HasSuffix(table[n-1], "dependencies") {
		return true, false
	}
	return false, n > 1 && strings.HasSuffix(table[n-2], "dependencies")
}

// poetryTable is cargoTable for Poetry and Pipenv.
func poetryTable(table []string) (names, one bool) {
	n := len(table)
	isDeps := func(t []string) bool {
		k := len(t)
		if k == 1 {
			return t[0] == "packages" || t[0] == "dev-packages"
		}
		return k >= 3 && t[0] == "tool" && t[1] == "poetry" && strings.HasSuffix(t[k-1], "dependencies")
	}
	if n > 0 && isDeps(table) {
		return true, false
	}
	return false, n > 1 && isDeps(table[:n-1])
}

// tomlNamedTables reads dependency tables whose keys are package names. rename
// is the field that gives the real name behind a local one.
func tomlNamedTables(c *collector, entries []tomlEntry, kind func([]string) (bool, bool), rename string) {
	type dep struct {
		name, version string
		line, col     int
	}
	var deps []*dep
	byKey := map[string]*dep{}
	get := func(key, name string, line, col int) *dep {
		d := byKey[key]
		if d == nil {
			d = &dep{name: name, line: line, col: col}
			byKey[key] = d
			deps = append(deps, d)
		}
		return d
	}
	for _, e := range entries {
		names, one := kind(e.table)
		table := strings.Join(e.table, "\x00")
		switch {
		case one:
			name := e.table[len(e.table)-1]
			d := get(table, name, e.line, e.col)
			if len(e.key) != 1 {
				continue
			}
			if e.key[0] == "version" {
				d.version = e.scalar()
			}
			if e.key[0] == rename && rename != "" && e.scalar() != "" {
				d.name = e.scalar()
			}
		case names && len(e.key) > 0:
			d := get(table+"\x00"+e.key[0], e.key[0], e.line, e.col)
			if len(e.key) > 1 {
				if e.key[1] == "version" {
					d.version = e.scalar()
				}
				if e.key[1] == rename && rename != "" && e.scalar() != "" {
					d.name = e.scalar()
				}
				continue
			}
			d.version = e.scalar()
			if d.version == "" {
				d.version = e.field("version")
			}
			if v := e.field(rename); rename != "" && v != "" {
				d.name = v
			}
		}
	}
	for _, d := range deps {
		if d.name == "python" && rename == "" { // the interpreter, not a package
			continue
		}
		c.add(d.line, d.col, d.name, d.version, string(c.li.Text(d.line)))
	}
}

// pythonTOML reads PEP 621 arrays, then the Poetry and Pipenv tables.
func pythonTOML(c *collector, entries []tomlEntry) {
	for _, e := range entries {
		if len(e.table) == 0 || e.table[0] != "project" || len(e.key) == 0 {
			continue
		}
		array := len(e.table) == 1 && (e.key[0] == "dependencies" && len(e.key) == 1 || e.key[0] == "optional-dependencies") ||
			len(e.table) == 2 && e.table[1] == "optional-dependencies"
		if !array {
			continue
		}
		for _, v := range e.values {
			if m := requirement.FindStringSubmatch(v.text); m != nil {
				c.add(v.line, v.col, m[1], m[2], string(c.li.Text(v.line)))
			}
		}
	}
	tomlNamedTables(c, entries, poetryTable, "")
}

// gradleCatalog reads the [libraries] of a Gradle version catalog.
func gradleCatalog(c *collector, entries []tomlEntry) {
	versions := map[string]string{}
	type lib struct {
		fields    map[string]tomlString
		line, col int
	}
	var libs []*lib
	byName := map[string]*lib{}
	for _, e := range entries {
		if len(e.table) == 0 || len(e.key) == 0 {
			continue
		}
		if e.table[0] == "versions" {
			versions[strings.Join(e.key, ".")] = e.scalar()
			continue
		}
		if e.table[0] != "libraries" {
			continue
		}
		name := e.key[0]
		rest := e.key[1:]
		if len(e.table) > 1 {
			name, rest = e.table[1], e.key
		}
		l := byName[name]
		if l == nil {
			l = &lib{fields: map[string]tomlString{}, line: e.line, col: e.col}
			byName[name] = l
			libs = append(libs, l)
		}
		for _, v := range e.values {
			key := v.key
			if key == "" {
				key = strings.Join(rest, ".")
			}
			l.fields[key] = v
		}
	}
	for _, l := range libs {
		coordinate, at := "", tomlString{line: l.line, col: l.col}
		version := l.fields["version"].text
		if version == "" {
			if ref := l.fields["version.ref"].text; ref != "" {
				version = versions[ref]
			}
		}
		if v, ok := l.fields["module"]; ok {
			coordinate, at = v.text, v
		} else if g, ok := l.fields["group"]; ok && l.fields["name"].text != "" {
			coordinate, at = g.text+":"+l.fields["name"].text, g
		} else if v, ok := l.fields[""]; ok { // alias = "group:name:version"
			if p := strings.Split(v.text, ":"); len(p) >= 2 {
				coordinate, at = p[0]+":"+p[1], v
				if len(p) > 2 {
					version = p[2]
				}
			}
		}
		if coordinate != "" {
			c.add(at.line, at.col, coordinate, version, string(c.li.Text(at.line)))
		}
	}
}
