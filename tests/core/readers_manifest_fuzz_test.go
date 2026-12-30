package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/manifest"
	"testing"
	"time"
)

// Every name picks a different parser, so the fuzzer chooses one with the bytes.
var mfreaderFuzzNames = []string{
	"a.csproj", "packages.config", "a.nuspec", "Directory.Packages.props", "pom.xml",
	"Cargo.toml", "pyproject.toml", "Pipfile", "libs.versions.toml", "package.json", "composer.json",
	"requirements.txt", "go.mod", "build.gradle", "build.gradle.kts", "Gemfile", "a.gemspec", "go.sum",
}

func FuzzMfreader(f *testing.F) {
	for i := range mfreaderFuzzNames {
		for _, s := range []string{"", "\xef\xbb\xbf", "<a><dependency>", "[dependencies]\nx = { package = \"", "{\"dependencies\":{\"a\":", "gem 'x', '", "/* \"a.b:c\" ", "a==1\r\n", "\x00\xff\n'\"(["} {
			f.Add(uint8(i), []byte(s))
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, b []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		name := mfreaderFuzzNames[int(which)%len(mfreaderFuzzNames)]
		if _, err := observe.Checked(manifest.Reader{}).Read(ctx, observe.File{Path: name, Lang: "manifest", Content: b}); err != nil {
			t.Fatal(err)
		}
	})
}
