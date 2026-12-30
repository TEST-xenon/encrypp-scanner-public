// Which library a package named in a manifest is.

package scan

import (
	"path"
	"strings"

	"encrypinv/internal/core/knowledge"
	langpkg "encrypinv/internal/core/lang"
)

// packageLibrary looks a manifest package up by name. It returns the library
// entity the knowledge base knows it as, or else the library of a binding that
// the package provides (ok with a library name). file is the manifest's path.
func (ix *Index) packageLibrary(file, name string) (ent knowledge.Entity, library string, ok bool) {
	if e, found := ix.kb.Resolve(name); found {
		return e, "", true
	}
	m, found := langpkg.ManifestFor(strings.ToLower(path.Base(file)))
	if !found {
		return knowledge.Entity{}, "", false
	}
	pkg := name
	if m.Ecosystem == langpkg.EcosystemMaven {
		group, _, coordinate := strings.Cut(name, ":")
		if !coordinate {
			return knowledge.Entity{}, "", false
		}
		if e, found := ix.kb.Resolve(group); found {
			return e, "", true
		}
		pkg = group
	}
	pkg = packageName(pkg)
	for _, lang := range langpkg.EcosystemBindingLangs(m.Ecosystem) {
		for lib := range ix.libNames[lang] {
			if providesLibrary(m.Ecosystem, pkg, packageName(lib)) && (library == "" || lib < library) {
				library = lib
			}
		}
	}
	return knowledge.Entity{}, library, library != ""
}

// packageName folds the spellings a registry treats as one.
func packageName(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }

// providesLibrary reports whether the package is where the library comes from.
// Equal names always are. Go modules and npm packages also provide the
// packages below them, and a NuGet package may be a part of a namespace. A
// Maven group must be equal: matching below it names unrelated artifacts.
func providesLibrary(ecosystem, pkg, lib string) bool {
	if pkg == lib {
		return true
	}
	switch ecosystem {
	case langpkg.EcosystemGo, langpkg.EcosystemNPM:
		return strings.HasPrefix(lib, pkg+"/")
	case langpkg.EcosystemNuGet:
		return strings.HasPrefix(pkg, lib+".")
	}
	return false
}
