package config

import (
	"bytes"
	"context"
	"encoding/xml"
	"strings"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

// readXML reports attribute settings with their element name. The XML parser
// handles comments and quoted attributes, so text that only resembles a tag
// cannot create a setting.
func readXML(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	dec := xml.NewDecoder(bytes.NewReader(f.Content))
	index := lines.NewLineIndex(f.Content)
	var out []observe.Observation
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := int(dec.InputOffset())
		tok, err := dec.Token()
		if err != nil {
			break
		}
		tag, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		end := int(dec.InputOffset())
		line, col := index.Position(start)
		for _, attr := range tag.Attr {
			if attr.Name.Local == "" || tag.Name.Local == "" {
				continue
			}
			o := f.New(observe.KindConfigKey, line, col)
			o.Symbol = observe.Sanitize(tag.Name.Local + "." + attr.Name.Local)
			o.Value = observe.Sanitize(strings.TrimSpace(attr.Value))
			o.Raw = observe.ClipRaw(string(f.Content[start:end]))
			out = append(out, o)
		}
	}
	observe.Sort(out)
	return out, nil
}
