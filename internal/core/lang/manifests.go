package lang

import "strings"

// The one table of dependency and build manifests. The walk uses it to give a
// file its kind and language, and the manifest reader uses it to choose a
// parser, so the two cannot drift apart.

// Manifest states.
const (
	ManifestRead   = "read"   // the dependency names are read
	ManifestLock   = "lock"   // a lock file: indirect dependencies, not read
	ManifestUnread = "unread" // a manifest format nothing parses yet
)

// Manifest syntaxes. A syntax names a parser, not a file.
const (
	SyntaxXML          = "xml"
	SyntaxTOML         = "toml"
	SyntaxJSON         = "json"
	SyntaxRequirements = "requirement-lines"
	SyntaxModuleLines  = "module-lines"
	SyntaxLiteralCalls = "literal-calls"
)

// Ecosystems: the package registries a manifest names packages of.
const (
	EcosystemMaven    = "maven"
	EcosystemNuGet    = "nuget"
	EcosystemNPM      = "npm"
	EcosystemPyPI     = "pypi"
	EcosystemCargo    = "cargo"
	EcosystemRubyGems = "rubygems"
	EcosystemComposer = "composer"
	EcosystemGo       = "go"
)

// ecosystemBindingLangs lists the binding languages whose library names are
// packages of an ecosystem.
var ecosystemBindingLangs = map[string][]string{
	EcosystemMaven:    {"java"},
	EcosystemNuGet:    {"csharp"},
	EcosystemNPM:      {"javascript", "typescript"},
	EcosystemPyPI:     {"python"},
	EcosystemCargo:    {"rust"},
	EcosystemRubyGems: {"ruby"},
	EcosystemComposer: {"php"},
	EcosystemGo:       {"go"},
}

// EcosystemBindingLangs returns the binding languages of an ecosystem.
func EcosystemBindingLangs(ecosystem string) []string { return ecosystemBindingLangs[ecosystem] }

// Manifest is one row of the table. A file matches by one of its exact base
// names, by an extension, or by a name that starts with Prefix and ends with
// Suffix (either may be empty, not both). All are lower case.
type Manifest struct {
	ID             string
	Names          []string
	Exts           []string
	Prefix, Suffix string
	Lang           string
	Ecosystem      string
	Syntax         string
	State          string
}

var manifests = []Manifest{
	// Read.
	{ID: "msbuild-project", Exts: []string{".csproj", ".fsproj", ".vbproj"}, Names: []string{"directory.build.props", "directory.packages.props"}, Lang: "xml", Ecosystem: EcosystemNuGet, Syntax: SyntaxXML, State: ManifestRead},
	{ID: "nuspec", Exts: []string{".nuspec"}, Names: []string{"packages.config"}, Lang: "xml", Ecosystem: EcosystemNuGet, Syntax: SyntaxXML, State: ManifestRead},
	{ID: "maven-pom", Names: []string{"pom.xml"}, Lang: "xml", Ecosystem: EcosystemMaven, Syntax: SyntaxXML, State: ManifestRead},
	{ID: "cargo", Names: []string{"cargo.toml"}, Lang: "toml", Ecosystem: EcosystemCargo, Syntax: SyntaxTOML, State: ManifestRead},
	{ID: "pyproject", Names: []string{"pyproject.toml"}, Lang: "toml", Ecosystem: EcosystemPyPI, Syntax: SyntaxTOML, State: ManifestRead},
	{ID: "pipfile", Names: []string{"pipfile"}, Lang: "toml", Ecosystem: EcosystemPyPI, Syntax: SyntaxTOML, State: ManifestRead},
	{ID: "gradle-catalog", Suffix: ".versions.toml", Lang: "toml", Ecosystem: EcosystemMaven, Syntax: SyntaxTOML, State: ManifestRead},
	{ID: "package-json", Names: []string{"package.json"}, Lang: "json", Ecosystem: EcosystemNPM, Syntax: SyntaxJSON, State: ManifestRead},
	{ID: "composer", Names: []string{"composer.json"}, Lang: "json", Ecosystem: EcosystemComposer, Syntax: SyntaxJSON, State: ManifestRead},
	{ID: "requirements", Names: []string{"requirements.in", "constraints.txt"}, Lang: "requirements", Ecosystem: EcosystemPyPI, Syntax: SyntaxRequirements, State: ManifestRead},
	{ID: "requirements-prefixed", Prefix: "requirements", Suffix: ".txt", Lang: "requirements", Ecosystem: EcosystemPyPI, Syntax: SyntaxRequirements, State: ManifestRead},
	{ID: "requirements-suffixed", Suffix: "-requirements.txt", Lang: "requirements", Ecosystem: EcosystemPyPI, Syntax: SyntaxRequirements, State: ManifestRead},
	{ID: "go-mod", Names: []string{"go.mod"}, Lang: "gomod", Ecosystem: EcosystemGo, Syntax: SyntaxModuleLines, State: ManifestRead},
	{ID: "gradle-groovy", Names: []string{"build.gradle"}, Lang: "groovy", Ecosystem: EcosystemMaven, Syntax: SyntaxLiteralCalls, State: ManifestRead},
	{ID: "gradle-kotlin", Names: []string{"build.gradle.kts"}, Lang: "kotlin", Ecosystem: EcosystemMaven, Syntax: SyntaxLiteralCalls, State: ManifestRead},
	{ID: "gemfile", Names: []string{"gemfile"}, Exts: []string{".gemspec"}, Lang: "ruby", Ecosystem: EcosystemRubyGems, Syntax: SyntaxLiteralCalls, State: ManifestRead},

	// Lock files.
	{ID: "go-sum", Names: []string{"go.sum"}, Lang: "gosum", Ecosystem: EcosystemGo, State: ManifestLock},
	{ID: "npm-lock", Names: []string{"package-lock.json", "npm-shrinkwrap.json"}, Lang: "json", Ecosystem: EcosystemNPM, State: ManifestLock},
	{ID: "yarn-lock", Names: []string{"yarn.lock"}, Lang: "yarn-lock", Ecosystem: EcosystemNPM, State: ManifestLock},
	{ID: "pnpm-lock", Names: []string{"pnpm-lock.yaml"}, Lang: "yaml", Ecosystem: EcosystemNPM, State: ManifestLock},
	{ID: "cargo-lock", Names: []string{"cargo.lock"}, Lang: "toml", Ecosystem: EcosystemCargo, State: ManifestLock},
	{ID: "poetry-lock", Names: []string{"poetry.lock"}, Lang: "toml", Ecosystem: EcosystemPyPI, State: ManifestLock},
	{ID: "pipfile-lock", Names: []string{"pipfile.lock"}, Lang: "json", Ecosystem: EcosystemPyPI, State: ManifestLock},
	{ID: "composer-lock", Names: []string{"composer.lock"}, Lang: "json", Ecosystem: EcosystemComposer, State: ManifestLock},
	{ID: "gemfile-lock", Names: []string{"gemfile.lock"}, Lang: "ruby", Ecosystem: EcosystemRubyGems, State: ManifestLock},
	{ID: "podfile-lock", Names: []string{"podfile.lock"}, Lang: "yaml", State: ManifestLock},
	{ID: "pubspec-lock", Names: []string{"pubspec.lock"}, Lang: "yaml", State: ManifestLock},

	// Formats nothing parses yet.
	{ID: "gradle-settings-groovy", Names: []string{"settings.gradle"}, Lang: "groovy", Ecosystem: EcosystemMaven, State: ManifestUnread},
	{ID: "gradle-settings-kotlin", Names: []string{"settings.gradle.kts"}, Lang: "kotlin", Ecosystem: EcosystemMaven, State: ManifestUnread},
	{ID: "go-work", Names: []string{"go.work"}, Lang: "gomod", Ecosystem: EcosystemGo, State: ManifestUnread},
	{ID: "setup-cfg", Names: []string{"setup.cfg"}, Lang: "ini", Ecosystem: EcosystemPyPI, State: ManifestUnread},
	{ID: "pubspec", Names: []string{"pubspec.yaml"}, Lang: "yaml", State: ManifestUnread},
	{ID: "podfile", Names: []string{"podfile"}, Lang: "ruby", State: ManifestUnread},
	{ID: "swift-package", Names: []string{"package.swift"}, Lang: "swift", State: ManifestUnread},
	{ID: "sbt", Names: []string{"build.sbt"}, Lang: "scala", Ecosystem: EcosystemMaven, State: ManifestUnread},
	{ID: "cmake", Names: []string{"cmakelists.txt"}, Lang: "cmake", State: ManifestUnread},
	{ID: "conan-text", Names: []string{"conanfile.txt"}, Lang: "conan", State: ManifestUnread},
	{ID: "conan-python", Names: []string{"conanfile.py"}, Lang: "python", State: ManifestUnread},
	{ID: "vcpkg", Names: []string{"vcpkg.json"}, Lang: "json", State: ManifestUnread},
}

// Manifests returns the table.
func Manifests() []Manifest { return manifests }

// ManifestFor returns the manifest row of a lower-case base name. An exact
// name wins over a pattern, and a pattern over an extension.
func ManifestFor(name string) (Manifest, bool) {
	for _, m := range manifests {
		for _, n := range m.Names {
			if name == n {
				return m, true
			}
		}
	}
	for _, m := range manifests {
		if m.Prefix+m.Suffix != "" && len(name) >= len(m.Prefix)+len(m.Suffix) &&
			strings.HasPrefix(name, m.Prefix) && strings.HasSuffix(name, m.Suffix) {
			return m, true
		}
	}
	for _, m := range manifests {
		for _, ext := range m.Exts {
			if len(name) > len(ext) && strings.HasSuffix(name, ext) {
				return m, true
			}
		}
	}
	return Manifest{}, false
}

// ManifestKind returns the language id for a lower-case manifest base name.
func ManifestKind(name string) (id string, ok bool) {
	m, ok := ManifestFor(name)
	return m.Lang, ok
}
