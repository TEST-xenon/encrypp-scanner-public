package manifest

import (
	"bytes"
	"encoding/json"
	"strings"

	"encrypinv/internal/core/lang"
)

// jsonGroups are the top-level objects whose keys are dependency names.
var jsonGroups = map[string]map[string]bool{
	lang.EcosystemNPM:      {"dependencies": true, "devDependencies": true, "optionalDependencies": true, "peerDependencies": true},
	lang.EcosystemComposer: {"require": true, "require-dev": true},
}

// platformPackage reports a Composer requirement on the platform, not a package.
func platformPackage(name string) bool {
	return name == "php" || strings.HasPrefix(name, "ext-") || strings.HasPrefix(name, "lib-")
}

// readJSON reads package.json and composer.json, keeping what was read before
// a syntax error.
func readJSON(c *collector, m lang.Manifest) {
	src := bytes.TrimPrefix(c.file.Content, []byte("\ufeff"))
	skipped := len(c.file.Content) - len(src)
	groups := jsonGroups[m.Ecosystem]
	d := json.NewDecoder(bytes.NewReader(src))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return
		}
		name, _ := key.(string)
		if !groups[name] {
			var skip json.RawMessage
			if d.Decode(&skip) != nil {
				return
			}
			continue
		}
		t, err := d.Token()
		if err != nil {
			return
		}
		if t != json.Delim('{') {
			if _, open := t.(json.Delim); open {
				return
			}
			continue
		}
		for d.More() {
			dep, err := d.Token()
			if err != nil {
				return
			}
			end := int(d.InputOffset())
			var raw json.RawMessage
			if d.Decode(&raw) != nil {
				return
			}
			pkg, _ := dep.(string)
			var version string
			if json.Unmarshal(raw, &version) != nil {
				continue
			}
			if m.Ecosystem == lang.EcosystemComposer && platformPackage(pkg) {
				continue
			}
			at := bytes.LastIndexByte(src[:max(end-1, 0)], '"')
			if at < 0 {
				at = 0
			}
			c.at(skipped+at, pkg, version)
		}
		if _, err := d.Token(); err != nil {
			return
		}
	}
}
