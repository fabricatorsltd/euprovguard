package scanner

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func byName(deps []Dependency) map[string]Dependency {
	found := make(map[string]Dependency, len(deps))
	for _, dep := range deps {
		found[dep.Name+"@"+dep.Version] = dep
	}
	return found
}

func TestRequirementsSeparateExactVersionsFromRanges(t *testing.T) {
	for _, test := range []struct {
		name                string
		parse               func(string) (string, string)
		spec, version, rest string
	}{
		{"npm caret", func(s string) (string, string) { v, c, _ := npmRequirement(s); return v, c }, "^5.0.0", "", "^5.0.0"},
		{"npm exact", func(s string) (string, string) { v, c, _ := npmRequirement(s); return v, c }, "5.55.1", "5.55.1", ""},
		{"npm short is a range", func(s string) (string, string) { v, c, _ := npmRequirement(s); return v, c }, "1.2", "", "1.2"},
		{"nuget bare", nugetRequirement, "7.6.1", "7.6.1", ""},
		{"nuget exact range", nugetRequirement, "[7.6.1]", "7.6.1", ""},
		{"nuget range", nugetRequirement, "[7.0,8.0)", "", "[7.0,8.0)"},
		{"nuget floating", nugetRequirement, "7.*", "", "7.*"},
		{"python pin", pythonRequirement, "==2.28.0", "2.28.0", ""},
		{"python floor", pythonRequirement, ">=2.28.0", "", ">=2.28.0"},
		{"python wildcard", pythonRequirement, "==2.*", "", "==2.*"},
		{"poetry bare", poetryRequirement, "1.4.2", "1.4.2", ""},
		{"poetry caret", poetryRequirement, "^1.4", "", "^1.4"},
		{"cargo bare is a caret", cargoRequirement, "1.0.3", "", "1.0.3"},
		{"cargo exact", cargoRequirement, "=1.0.3", "1.0.3", ""},
	} {
		version, rest := test.parse(test.spec)
		if version != test.version || rest != test.rest {
			t.Errorf("%s: %q = (%q, %q), want (%q, %q)", test.name, test.spec, version, rest, test.version, test.rest)
		}
	}
	if _, constraint, local := npmRequirement("workspace:*"); !local || constraint != "workspace:*" {
		t.Errorf("workspace protocol = (%q, %v), want a local constraint", constraint, local)
	}
}

func TestPackageJSONKeepsNoVersionForARange(t *testing.T) {
	root := writeFiles(t, map[string]string{"package.json": `{
		"license": "MIT",
		"dependencies": {"svelte": "^5.0.0", "left-pad": "1.3.0", "@ic/svelte": "workspace:*"},
		"devDependencies": {"vite": "~6.2.6"}
	}`})
	deps, err := ParsePackageJSON(filepath.Join(root, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := byName(deps)
	if dep, ok := found["svelte@"]; !ok || dep.Constraint != "^5.0.0" || dep.PURL != "pkg:npm/svelte" {
		t.Errorf("a caret range must not become its floor: %+v", deps)
	}
	if dep, ok := found["left-pad@1.3.0"]; !ok || dep.License != "" {
		t.Errorf("an exact version is kept, and the project license is not the dependency's: %+v", dep)
	}
	if dep := found["@ic/svelte@"]; !dep.Local {
		t.Errorf("a workspace dependency is local: %+v", dep)
	}
	if dep := found["vite@"]; !dep.Direct || !dep.Dev {
		t.Errorf("a dev dependency is still declared directly: %+v", dep)
	}
}

func TestPackageLockSkipsWorkspaceMembers(t *testing.T) {
	root := writeFiles(t, map[string]string{"package-lock.json": `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "root"},
			"packages/ui": {"name": "@ic/ui", "version": "0.1.0"},
			"node_modules/@ic/ui": {"resolved": "packages/ui", "link": true},
			"node_modules/svelte": {"version": "5.55.1"},
			"node_modules/vite": {"version": "6.4.2", "dev": true},
			"node_modules/a/node_modules/b": {"version": "1.0.0"}
		}
	}`})
	deps, err := ParsePackageLockJSON(filepath.Join(root, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := byName(deps)
	if len(deps) != 3 {
		t.Fatalf("deps = %+v, want svelte, vite and b", deps)
	}
	if dep := found["svelte@5.55.1"]; !dep.Locked {
		t.Errorf("a lock file entry is locked: %+v", dep)
	}
	if dep := found["vite@6.4.2"]; !dep.Dev {
		t.Errorf("the dev flag of the lock is kept: %+v", dep)
	}
	if _, ok := found["b@1.0.0"]; !ok {
		t.Errorf("nested packages are installed packages: %+v", deps)
	}
}

func TestPackageLockV1MarksLinkedPackagesLocal(t *testing.T) {
	root := writeFiles(t, map[string]string{"package-lock.json": `{
		"lockfileVersion": 1,
		"dependencies": {
			"@ic/ui": {"version": "file:packages/ui"},
			"express": {"version": "4.18.2", "dependencies": {"debug": {"version": "2.6.9"}}}
		}
	}`})
	deps, err := ParsePackageLockJSON(filepath.Join(root, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := byName(deps)
	if dep := found["@ic/ui@"]; !dep.Local {
		t.Errorf("a linked package is the project's own: %+v", dep)
	}
	if _, ok := found["debug@2.6.9"]; !ok {
		t.Errorf("nested v1 dependencies are installed packages: %+v", deps)
	}
}

func TestYarnLockReadsBerryFormat(t *testing.T) {
	root := writeFiles(t, map[string]string{"yarn.lock": `# This file is generated by running "yarn install"

__metadata:
  version: 6
  cacheKey: 8

"@sveltejs/kit@npm:^2.16.0":
  version: 2.56.1
  resolution: "@sveltejs/kit@npm:2.56.1"

"@ic/ui@workspace:packages/ui":
  version: 0.0.0-use.local
  resolution: "@ic/ui@workspace:packages/ui"

"lodash@npm:^4.17.20, lodash@npm:^4.17.21":
  version: 4.17.21
`})
	deps, err := ParseYarnLock(filepath.Join(root, "yarn.lock"))
	if err != nil {
		t.Fatal(err)
	}
	found := byName(deps)
	if len(deps) != 2 || !found["@sveltejs/kit@2.56.1"].Locked || !found["lodash@4.17.21"].Locked {
		t.Fatalf("deps = %+v, want kit and lodash only", deps)
	}
}

func TestPnpmLockResolvesEveryFormat(t *testing.T) {
	v9 := `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      svelte:
        specifier: ^5.0.0
        version: 5.55.1
      '@ic/ui':
        specifier: workspace:*
        version: link:packages/ui
    devDependencies:
      vite:
        specifier: ^6.2.6
        version: 6.4.2(@types/node@22.0.0)

  packages/ui:
    dependencies:
      '@sveltejs/kit':
        specifier: ^2.16.0
        version: 2.56.1(svelte@5.55.1)(vite@6.4.2)

packages:

  '@sveltejs/kit@2.56.1':
    resolution: {integrity: sha512-x}

  esbuild@0.24.2:
    resolution: {integrity: sha512-y}

  svelte@5.55.1:
    resolution: {integrity: sha512-z}

  vite@6.4.2:
    resolution: {integrity: sha512-w}

snapshots:

  vite@6.4.2(@types/node@22.0.0):
    dependencies:
      esbuild: 0.24.2
`
	v6 := `lockfileVersion: '6.0'

dependencies:
  svelte:
    specifier: ^5.0.0
    version: 5.55.1

packages:

  /svelte@5.55.1:
    resolution: {integrity: sha512-z}
    dev: false

  /vite@6.4.2(@types/node@22.0.0):
    resolution: {integrity: sha512-w}
    dev: true
`
	v5 := `lockfileVersion: 5.4

specifiers:
  react-dom: ^17.0.0

dependencies:
  react-dom: 17.0.2_react@17.0.2

packages:

  /react-dom/17.0.2_react@17.0.2:
    resolution: {integrity: sha512-a}
    dev: false

  /@babel/core/7.20.0:
    resolution: {integrity: sha512-b}
    dev: true
`
	for name, test := range map[string]struct {
		lock   string
		want   []string
		direct []string
		dev    []string
	}{
		"v9": {v9, []string{"@sveltejs/kit@2.56.1", "esbuild@0.24.2", "svelte@5.55.1", "vite@6.4.2"}, []string{"@sveltejs/kit@2.56.1", "svelte@5.55.1", "vite@6.4.2"}, []string{"vite@6.4.2"}},
		"v6": {v6, []string{"svelte@5.55.1", "vite@6.4.2"}, []string{"svelte@5.55.1"}, []string{"vite@6.4.2"}},
		"v5": {v5, []string{"@babel/core@7.20.0", "react-dom@17.0.2"}, []string{"react-dom@17.0.2"}, []string{"@babel/core@7.20.0"}},
	} {
		root := writeFiles(t, map[string]string{"pnpm-lock.yaml": test.lock})
		deps, err := ParsePnpmLock(filepath.Join(root, "pnpm-lock.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var got, direct, dev []string
		for _, dep := range deps {
			key := dep.Name + "@" + dep.Version
			got = append(got, key)
			if !dep.Locked {
				t.Errorf("%s: %s is not marked locked", name, key)
			}
			if dep.Direct {
				direct = append(direct, key)
			}
			if dep.Dev {
				dev = append(dev, key)
			}
		}
		for _, list := range [][]string{got, direct, dev} {
			sort.Strings(list)
		}
		if !equal(got, test.want) || !equal(direct, test.direct) || !equal(dev, test.dev) {
			t.Errorf("%s: got %v direct %v dev %v, want %v direct %v dev %v", name, got, direct, dev, test.want, test.direct, test.dev)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if a[index] != b[index] {
			return false
		}
	}
	return true
}

func TestFindNPMWorkspacesReadsBothDeclarations(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"package.json":                  `{"workspaces": {"packages": ["apps/*"]}}`,
		"pnpm-workspace.yaml":           "packages:\n  - 'packages/**'\n  - '!packages/ignored'\n",
		"apps/web/package.json":         `{"name": "web", "version": "1.0.0"}`,
		"packages/ui/package.json":      `{"name": "@ic/ui", "version": "0.1.0"}`,
		"packages/deep/x/package.json":  `{"name": "x", "version": "2.0.0"}`,
		"packages/ignored/package.json": `{"name": "ignored"}`,
		"node_modules/y/package.json":   `{"name": "y"}`,
	})
	members, err := FindNPMWorkspaces(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, member := range members {
		names = append(names, member.Name+"@"+member.Version)
	}
	sort.Strings(names)
	if want := []string{"@ic/ui@0.1.0", "web@1.0.0", "x@2.0.0"}; !equal(names, want) {
		t.Fatalf("members = %v, want %v", names, want)
	}
}

func TestCSProjTakesCentralVersions(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"Directory.Packages.props": `<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Scriban" Version="7.6.1" />
    <PackageVersion Include="MimeKit" Version="4.0.0" />
    <PackageVersion Include="Serilog" Version="3.0.0" />
    <GlobalPackageReference Include="Nerdbank.GitVersioning" Version="3.6.0" />
  </ItemGroup>
</Project>`,
		"src/Directory.Packages.props": `<Project>
  <Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, $(MSBuildThisFileDirectory)..))" />
  <ItemGroup>
    <PackageVersion Update="MimeKit" Version="4.1.0" />
  </ItemGroup>
</Project>`,
		"src/App/App.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="scriban" />
    <PackageReference Include="MimeKit" />
    <PackageReference Include="Serilog" VersionOverride="3.1.1" />
    <PackageReference Include="Unknown" />
    <PackageReference Include="Elements"><Version>1.2.3</Version></PackageReference>
  </ItemGroup>
</Project>`,
	})
	deps, err := ParseCSProj(filepath.Join(root, "src", "App", "App.csproj"))
	if err != nil {
		t.Fatal(err)
	}
	found := byName(deps)
	for _, want := range []string{"scriban@7.6.1", "MimeKit@4.1.0", "Serilog@3.1.1", "Unknown@", "Elements@1.2.3", "Nerdbank.GitVersioning@3.6.0"} {
		if _, ok := found[want]; !ok {
			t.Errorf("missing %s in %+v", want, deps)
		}
	}
	if len(deps) != 6 {
		t.Errorf("deps = %d, want 6: %+v", len(deps), deps)
	}
}

func TestFindDotNetProjectsFollowsSolutions(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"Backend.sln": "Microsoft Visual Studio Solution File, Format Version 12.00\r\n" +
			`Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\Api\Api.csproj", "{11111111-1111-1111-1111-111111111111}"` + "\r\nEndProject\r\n" +
			`Project("{2150E333-8FDC-42A3-9474-1A3956D46DE8}") = "src", "src", "{22222222-2222-2222-2222-222222222222}"` + "\r\nEndProject\r\n",
		"Tools.slnx":           `<Solution><Folder Name="/tools/"><Project Path="tools/Cli/Cli.fsproj" /></Folder></Solution>`,
		"src/Api/Api.csproj":   `<Project />`,
		"tools/Cli/Cli.fsproj": `<Project />`,
		"Root.csproj":          `<Project />`,
	})
	projects, err := FindDotNetProjects(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, project := range projects {
		rel, _ := filepath.Rel(root, project)
		names = append(names, filepath.ToSlash(rel))
	}
	sort.Strings(names)
	if want := []string{"Root.csproj", "src/Api/Api.csproj", "tools/Cli/Cli.fsproj"}; !equal(names, want) {
		t.Fatalf("projects = %v, want %v", names, want)
	}
}
