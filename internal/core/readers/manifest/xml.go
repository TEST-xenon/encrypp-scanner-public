package manifest

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"

	"encrypinv/internal/core/lang"
)

// element is one open XML element with the text its direct children gave.
type element struct {
	name   string
	fields map[string]string
	at     map[string]int // byte offset of a field's text
	names  []string       // package names stated by the start tag
	nameAt []int
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return strings.TrimSpace(a.Value)
		}
	}
	return ""
}

// readXML reads Maven, MSBuild and NuGet files. On a syntax error it keeps
// what was read before it.
func readXML(c *collector, m lang.Manifest) {
	src := c.file.Content
	d := xml.NewDecoder(bytes.NewReader(src))
	d.Entity = xml.HTMLEntity
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	maven := m.Ecosystem == lang.EcosystemMaven
	var stack []*element
	for {
		start := int(d.InputOffset())
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			e := &element{name: t.Name.Local, fields: map[string]string{}, at: map[string]int{}}
			if !maven {
				packageNames(e, t, src[start:int(d.InputOffset())], start)
			}
			stack = append(stack, e)
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text == "" || len(stack) < 2 {
				continue
			}
			at := start + bytes.Index(src[start:], []byte(text[:1]))
			parent := stack[len(stack)-2]
			field := stack[len(stack)-1].name
			parent.fields[field], parent.at[field] = text, at
		case xml.EndElement:
			if len(stack) == 0 {
				continue
			}
			closeElement(c, stack[len(stack)-1], maven)
			stack = stack[:len(stack)-1]
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		closeElement(c, stack[i], maven)
	}
}

// packageNames records the names an MSBuild or NuGet start tag states.
func packageNames(e *element, t xml.StartElement, tag []byte, start int) {
	value := ""
	switch t.Name.Local {
	case "PackageReference", "PackageVersion":
		value = attr(t, "Include")
		if value == "" {
			value = attr(t, "Update")
		}
	case "package", "dependency":
		value = attr(t, "id")
	default:
		return
	}
	if v := attr(t, "Version"); v != "" {
		e.fields["Version"] = v
	} else if v := attr(t, "VersionOverride"); v != "" {
		e.fields["Version"] = v
	}
	for _, name := range strings.Split(value, ";") {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, "$@*%") {
			continue
		}
		at := bytes.Index(tag, []byte(name))
		if at < 0 {
			at = 0
		}
		e.names, e.nameAt = append(e.names, name), append(e.nameAt, start+at)
	}
}

func closeElement(c *collector, e *element, maven bool) {
	if maven {
		if e.name != "dependency" || e.fields["artifactId"] == "" {
			return
		}
		name := e.fields["artifactId"]
		if g := e.fields["groupId"]; g != "" {
			name = g + ":" + name
		}
		c.at(e.at["artifactId"], name, e.fields["version"])
		return
	}
	version := e.fields["Version"]
	if version == "" {
		version = e.fields["version"]
	}
	for i, name := range e.names {
		c.at(e.nameAt[i], name, version)
	}
}
