package core_test

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/manifest"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// mfDeps is "line:col name version" for each dependency read.
func mfDeps(t *testing.T, file, src string) []string {
	t.Helper()
	obs, err := observe.Checked(manifest.Reader{}).Read(context.Background(), observe.File{Path: file, Lang: "manifest", Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, o := range obs {
		if o.Kind != observe.KindDependency {
			t.Fatalf("unexpected kind %s", o.Kind)
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%d:%d %s %s", o.Line, o.Col, o.Symbol, o.Value)))
	}
	return out
}

func TestMfreaderForms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, src string
		want            []string
	}{
		{"any project name", "src/Jose.Web.csproj", `<Project><ItemGroup><PackageReference Include="Pkg" Version="1.2" /></ItemGroup></Project>`, []string{"1:48 Pkg 1.2"}},
		{"fsproj", "a.fsproj", `<PackageReference Include="Pkg" />`, []string{"1:28 Pkg"}},
		{"vbproj", "a.vbproj", `<PackageReference Include="Pkg" />`, []string{"1:28 Pkg"}},
		{"element over lines", "a.csproj", "<Project>\n <PackageReference\n   Include=\"Pkg\"\n   Version=\"2.0\"/>\n</Project>", []string{"3:13 Pkg 2.0"}},
		{"version child", "a.csproj", "<Project>\n<PackageReference Include=\"Pkg\">\n<Version>3.1</Version>\n</PackageReference>\n</Project>", []string{"2:28 Pkg 3.1"}},
		{"central version", "Directory.Packages.props", `<Project><PackageVersion Include="Pkg" Version="4" /></Project>`, []string{"1:35 Pkg 4"}},
		{"update", "Directory.Build.props", `<PackageReference Update="Pkg" Version="5" />`, []string{"1:27 Pkg 5"}},
		{"commented out", "a.csproj", "<Project><!-- <PackageReference Include=\"Pkg\" /> --></Project>", []string{}},
		{"property name", "a.csproj", `<PackageReference Include="$(Name)" />`, []string{}},
		{"nuspec", "a.nuspec", "<package><metadata><id>Me</id><dependencies>\n<dependency id=\"Pkg\" version=\"1\" />\n</dependencies></metadata></package>", []string{"2:17 Pkg 1"}},
		{"packages.config", "packages.config", "<packages>\n  <package id=\"Pkg\" version=\"6\" />\n</packages>", []string{"2:16 Pkg 6"}},
		{"pom exclusion", "pom.xml", "<project><dependencies><dependency>\n<groupId>g.h</groupId>\n<artifactId>a</artifactId>\n<exclusions><exclusion><groupId>x</groupId><artifactId>y</artifactId></exclusion></exclusions>\n</dependency></dependencies></project>", []string{"3:13 g.h:a"}},
		{"cargo", "Cargo.toml", "[dependencies]\nring = \"0.17\"\nlocal = { package = \"real-name\", version = \"1\", features = [\"x\"] }\nserde.workspace = true\n[dev-dependencies.other]\npackage = \"renamed\"\nversion = \"2\"\n[target.'cfg(unix)'.build-dependencies]\nrsa = { version = \"0.9\" }\n[package]\nname = \"me\"\n",
			[]string{"2:1 ring 0.17", "3:1 real-name 1", "4:1 serde", "5:1 renamed 2", "9:1 rsa 0.9"}},
		{"pep 621", "pyproject.toml", "[project]\nname = \"me\"\ndependencies = [\"a==1\", 'b']\noptional-dependencies.x = [\"c==2\"]\n",
			[]string{"3:18 a 1", "3:26 b", "4:29 c 2"}},
		{"poetry", "pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\npyjwt = \"^2\"\ncryptography = { version = \"43\", extras = [\"ssh\"] }\n[tool.poetry.group.dev.dependencies]\npynacl = \"1\"\n[tool.poetry.dependencies.bcrypt]\nversion = \"4\"\n",
			[]string{"3:1 pyjwt ^2", "4:1 cryptography 43", "6:1 pynacl 1", "7:1 bcrypt 4"}},
		{"pipfile", "Pipfile", "[packages]\npycryptodome = \"*\"\n[dev-packages]\necdsa = {version = \"0.19\"}\n[requires]\npython_version = \"3\"\n",
			[]string{"2:1 pycryptodome *", "4:1 ecdsa 0.19"}},
		{"catalog", "gradle/libs.versions.toml", "[versions]\nbc = \"1.78\"\n[libraries]\nbc = { module = \"org.bouncycastle:bcprov-jdk18on\", version.ref = \"bc\" }\ntink = { group = \"com.google.crypto.tink\", name = \"tink\", version = \"1.0\" }\nshort = \"a.b:c:2\"\n[plugins]\nx = { id = \"y:z\" }\n",
			[]string{"4:18 org.bouncycastle:bcprov-jdk18on 1.78", "5:19 com.google.crypto.tink:tink 1.0", "6:10 a.b:c 2"}},
		{"package.json", "package.json", "{\n \"name\": \"node-forge-not-a-dependency\",\n \"dependencies\": {\n  \"node-forge\": \"^1\"\n },\n \"scripts\": {\"a\": \"b\"}\n}", []string{"4:3 node-forge ^1"}},
		{"composer", "composer.json", "{\n\"require\": {\n\"php\": \">=8\",\n\"ext-openssl\": \"*\",\n\"firebase/php-jwt\": \"^6\"\n},\n\"require-dev\": {\"phpseclib/phpseclib\": \"3\"}\n}", []string{"5:1 firebase/php-jwt ^6", "7:17 phpseclib/phpseclib 3"}},
		{"broken json", "package.json", "{\"dependencies\":{\"a\":\"1\",", []string{"1:18 a 1"}},
		{"broken toml", "Cargo.toml", "[dependencies\nx = [\n", []string{}},
		{"broken xml", "a.csproj", "<Project><PackageReference Include=\"Pkg\" /><Item", []string{"1:37 Pkg"}},
		{"requirements prefix", "requirements-dev.txt", "pyjwt==2\n-r other.txt\n", []string{"1:1 pyjwt 2"}},
		{"requirements suffix", "test-requirements.txt", "pyjwt\n", []string{"1:1 pyjwt"}},
		{"gradle groovy", "build.gradle", "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk18on:1.78'\n  api group: 'com.google.crypto.tink', name: 'tink', version: '1'\n  implementation libs.bouncycastle\n  implementation project(':core')\n  // implementation 'a.b:commented:1'\n  /* 'a.b:blocked:1' */\n  exclude group: 'x.y', module: 'z'\n}\n",
			[]string{"2:19 org.bouncycastle:bcprov-jdk18on 1.78", "3:15 com.google.crypto.tink:tink 1"}},
		{"gradle kotlin", "build.gradle.kts", "dependencies {\n  implementation(\"io.jsonwebtoken:jjwt-api:0.12\")\n  url(\"https://example.org/a\") // \"a.b:c:1\"\n}\n", []string{"2:19 io.jsonwebtoken:jjwt-api 0.12"}},
		{"gemfile", "Gemfile", "source 'https://rubygems.org'\ngem 'jwt', '~> 2'\n  gem(\"rbnacl\")\n# gem 'commented'\n=begin\ngem 'blocked'\n=end\n", []string{"2:6 jwt ~> 2", "3:8 rbnacl"}},
		{"gemspec", "x.gemspec", "Gem::Specification.new do |s|\n  s.add_dependency 'bcrypt', '>= 3'\n  s.add_development_dependency(\"rspec\")\nend\n", []string{"2:21 bcrypt >= 3", "3:33 rspec"}},
		{"lock file", "Cargo.lock", "[[package]]\nname = \"ring\"\n", []string{}},
		{"unread format", "CMakeLists.txt", "find_package(OpenSSL)\n", []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mfDeps(t, tc.file, tc.src); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// Every row of the table is read by a parser or says why it is not.
func TestMfreaderEveryRowIsReadOrDeclared(t *testing.T) {
	t.Parallel()
	sample := map[string]string{
		lang.SyntaxXML:          "<x><dependency><groupId>a</groupId><artifactId>b</artifactId></dependency><package id=\"b\"/></x>",
		lang.SyntaxTOML:         "[dependencies]\na = \"1\"\n[packages]\na = \"1\"\n[libraries]\na = \"b:c\"\n",
		lang.SyntaxJSON:         "{\"dependencies\":{\"a\":\"1\"},\"require\":{\"a/b\":\"1\"}}",
		lang.SyntaxRequirements: "a==1\n",
		lang.SyntaxModuleLines:  "require a.b/c v1\n",
		lang.SyntaxLiteralCalls: "implementation 'a.b:c:1'\ngem 'a'\n",
	}
	seen := map[string]bool{}
	for _, m := range lang.Manifests() {
		if seen[m.ID] {
			t.Errorf("duplicate row %s", m.ID)
		}
		seen[m.ID] = true
		var names []string
		names = append(names, m.Names...)
		for _, e := range m.Exts {
			names = append(names, "x"+e)
		}
		if m.Prefix+m.Suffix != "" {
			names = append(names, m.Prefix+"x"+m.Suffix)
		}
		for _, name := range names {
			got, ok := lang.ManifestFor(name)
			if !ok || got.State != m.State || got.Syntax != m.Syntax {
				t.Errorf("%s: %q resolves to %q", m.ID, name, got.ID)
			}
			switch m.State {
			case lang.ManifestRead:
				if len(mfDeps(t, name, sample[m.Syntax])) == 0 {
					t.Errorf("%s: %q: the %s parser read nothing", m.ID, name, m.Syntax)
				}
			case lang.ManifestLock, lang.ManifestUnread:
				if m.Syntax != "" {
					t.Errorf("%s: a %s row has a parser", m.ID, m.State)
				}
			default:
				t.Errorf("%s: unknown state %q", m.ID, m.State)
			}
		}
	}
}

func TestMfreaderPackageLeads(t *testing.T) {
	t.Parallel()
	cases := []struct {
		file, src string
		leads     int
	}{
		{"build.gradle", "implementation 'org.bouncycastle:bcpkix-jdk15to18:1'\n", 1},
		{"pom.xml", "<dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId></dependency>", 1},
		{"pom.xml", "<dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId></dependency>", 0},
		{"pom.xml", "<dependency><groupId>org.keycloak</groupId><artifactId>keycloak-admin-ui</artifactId></dependency>", 0},
		{"build.gradle", "implementation libs.bouncycastle\n", 0},
		{"build.gradle", "// implementation 'org.bouncycastle:bcprov-jdk18on:1'\n", 0},
		{"a.csproj", `<PackageReference Include="System.Security.Cryptography.Xml" />`, 1},
		{"a.csproj", `<PackageReference Include="Newtonsoft.Json" />`, 0},
		{"go.mod", "require github.com/golang-jwt/jwt/v5 v5.0.0\n", 1},
		{"package.json", `{"dependencies":{"@noble/hashes":"1","lodash":"4"}}`, 1},
		{"requirements.txt", "argon2_cffi==1\nargon2-cffi-bindings==1\n", 1},
		{"Gemfile", "gem 'rbnacl'\ngem 'rails'\n", 1},
		{"Cargo.toml", "[dependencies]\ned25519-dalek = \"2\"\ntokio = \"1\"\n", 1},
		{"pom.xml", "<dependency><groupId>a", 0},
	}
	for _, tc := range cases {
		t.Run(tc.file+" "+tc.src, func(t *testing.T) {
			dir := scanengTree(t, map[string]string{tc.file: tc.src})
			res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
			if err != nil {
				t.Fatal(err)
			}
			doc := res.Document
			if len(doc.Findings) != 0 {
				t.Errorf("a manifest gave findings: %+v", doc.Findings)
			}
			if len(doc.Leads) != tc.leads {
				t.Errorf("got %d leads, want %d: %+v", len(doc.Leads), tc.leads, doc.Leads)
			}
		})
	}
}
