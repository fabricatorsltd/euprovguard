package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fabricatorsltd/euprovguard/pkg/scanner"
)

func writeModule(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	manifest := `module example.com/sample

go 1.22

require (
	github.com/example/one v1.2.3
	github.com/example/two v0.4.0
)
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestRunOfflineIsNotAnAllClear is the property that matters to a caller gating
// a build: a scan that could not consult the vulnerability databases reports
// zero findings, and saying so without saying why would be a lie.
func TestRunOfflineIsNotAnAllClear(t *testing.T) {
	result, err := Run(context.Background(), Options{
		Path:        writeModule(t),
		Offline:     true,
		DisableSAST: true,
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(result.Dependencies) != 2 {
		t.Fatalf("dependencies = %d, want 2", len(result.Dependencies))
	}
	if result.BOM == nil || len(result.BOM.Components) != 2 {
		t.Fatalf("the document does not describe the dependencies: %+v", result.BOM)
	}
	if len(result.Vulnerabilities) != 0 {
		t.Fatalf("offline mode reported vulnerabilities: %+v", result.Vulnerabilities)
	}
	if len(result.Degraded) == 0 {
		t.Fatal("an offline scan must record that it is incomplete")
	}
	if result.Clean() {
		t.Fatal("Clean() must be false when the scan was degraded")
	}
	if result.Total() != 0 {
		t.Fatalf("Total() = %d, want 0", result.Total())
	}
}

func TestRunReportsProgressAndDegradation(t *testing.T) {
	var progress, warnings []string
	_, err := Run(context.Background(), Options{
		Path:        writeModule(t),
		Offline:     true,
		DisableSAST: true,
		Logf:        func(format string, args ...any) { progress = append(progress, format) },
		Warnf:       func(format string, args ...any) { warnings = append(warnings, format) },
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(progress) == 0 {
		t.Error("no progress was reported")
	}
	if len(warnings) == 0 {
		t.Error("degradation was recorded but never reported as it happened")
	}
}

func TestRunRejectsAnUnusablePath(t *testing.T) {
	if _, err := Run(context.Background(), Options{Path: filepath.Join(t.TempDir(), "absent")}); err == nil {
		t.Fatal("a missing directory must be an error, not an empty scan")
	}

	file := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), Options{Path: file}); err == nil {
		t.Fatal("a file is not a project root")
	}
}

func TestRunHonoursACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Run(ctx, Options{Path: writeModule(t), Offline: true, DisableSAST: true}); err == nil {
		t.Fatal("a cancelled context must stop the scan")
	}
}

func TestMergeDependenciesKeepsTheStrongerClaim(t *testing.T) {
	merged := mergeDependencies([]scanner.Dependency{
		{Ecosystem: "go", Name: "example.com/one", Version: "1.0.0", Direct: false, Dev: true},
		{Ecosystem: "go", Name: "Example.com/One", Version: "1.0.0", Direct: true, Dev: true},
		{Ecosystem: "go", Name: "example.com/one", Version: "1.0.0", Direct: false, Dev: false},
		{Ecosystem: "go", Name: "example.com/two", Version: "2.0.0"},
	})

	if len(merged) != 2 {
		t.Fatalf("merged = %d entries, want 2", len(merged))
	}
	if !merged[0].Direct {
		t.Error("a direct dependency reported once must stay direct")
	}
	if merged[0].Dev {
		t.Error("a runtime dependency reported once must not stay a dev dependency")
	}
}

func TestScanManifestRejectsAnUnknownEcosystem(t *testing.T) {
	if _, err := ScanManifest("brainfuck", "go.mod"); err == nil {
		t.Fatal("an unknown ecosystem must be an error")
	}
}

func TestRunPreservesAcceptedFindings(t *testing.T) {
	root := writeModule(t)
	for name, text := range map[string]string{
		"a.c":                "\nstrcpy(a, b);\nstrcpy(a, user_input);\n",
		scanner.BaselineFile: `{"sast":[{"rule":"MEM-001","file":"a.c","line":"strcpy(a, b);","reason":"bounded source"},{"rule":"MEM-002","file":"removed.c","line":"sprintf(a, b);","reason":"obsolete"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var warnings []string
	result, err := Run(context.Background(), Options{Path: root, Offline: true, Workers: 1,
		Warnf: func(format string, args ...any) { warnings = append(warnings, format) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total() != 1 || len(result.SuppressedSAST) != 1 || len(result.UnusedSuppressions) != 1 || len(result.BOM.Vulnerabilities) != 2 {
		t.Fatalf("unexpected findings: %+v", result)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "unused SAST suppression") {
		t.Fatalf("unused baseline not warned: %v", warnings)
	}
	accepted := result.BOM.Vulnerabilities[1]
	if accepted.Analysis.Detail != "bounded source" || accepted.Analysis.State != "in_triage" || accepted.Analysis.Response[0] != "will_not_fix" {
		t.Fatalf("acceptance lost or marked fixed: %+v", accepted)
	}
	found := false
	for _, property := range accepted.Properties {
		if property.Name == "euprovguard:sast:status" && property.Value == "accepted" {
			found = true
		}
	}
	if !found {
		t.Fatal("SBOM has no accepted status")
	}
}

func writeProject(t *testing.T, files map[string]string) string {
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

func offlineScan(t *testing.T, root string) *Result {
	t.Helper()
	result, err := Run(context.Background(), Options{Path: root, Offline: true, DisableSAST: true})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func components(result *Result) map[string]scanner.Dependency {
	found := make(map[string]scanner.Dependency)
	for _, dep := range result.Dependencies {
		found[dep.Name+"@"+dep.Version] = dep
	}
	return found
}

func unresolvedDegradation(result *Result) string {
	for _, reason := range result.Degraded {
		if strings.Contains(reason, "no resolved version") {
			return reason
		}
	}
	return ""
}

// A versionless central-managed reference next to a lock file that pins it
// must become the locked version, not a second component without a version.
func TestRunResolvesAVersionlessReferenceFromTheLockFile(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{
		"Example.csproj": `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Scriban" /></ItemGroup></Project>`,
		"packages.lock.json": `{"version": 1, "dependencies": {"net10.0": {
			"Scriban": {"type": "Direct", "requested": "[7.6.1, )", "resolved": "7.6.1", "contentHash": "x"}}}}`,
	}))
	if len(result.Dependencies) != 1 {
		t.Fatalf("dependencies = %+v, want Scriban@7.6.1 alone", result.Dependencies)
	}
	if dep, ok := components(result)["Scriban@7.6.1"]; !ok || !dep.Direct || !dep.Locked {
		t.Fatalf("Scriban is not the locked direct dependency: %+v", result.Dependencies)
	}
	if reason := unresolvedDegradation(result); reason != "" {
		t.Fatalf("a resolved reference was reported unresolved: %s", reason)
	}
	if got := matchableDeps(result.Dependencies); len(got) != 1 || got[0].Version != "7.6.1" {
		t.Fatalf("matched = %+v, want Scriban@7.6.1", got)
	}
}

// Nothing resolves the reference: it is recorded, never matched, and the
// scan says it is incomplete.
func TestRunNeverMatchesAnUnresolvedVersion(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{
		"Example.csproj": `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Scriban" /></ItemGroup></Project>`,
	}))
	if len(result.Dependencies) != 1 || result.Dependencies[0].Version != "" {
		t.Fatalf("dependencies = %+v, want Scriban without a version", result.Dependencies)
	}
	if got := matchableDeps(result.Dependencies); len(got) != 0 {
		t.Fatalf("an unresolved version was sent to matching: %+v", got)
	}
	if !strings.Contains(unresolvedDegradation(result), "nuget:Scriban") {
		t.Fatalf("degraded = %v, want the unresolved reference named", result.Degraded)
	}
	component := result.BOM.Components[0]
	if !component.Unresolved() || component.PURL != "pkg:nuget/Scriban" {
		t.Fatalf("component = %+v, want an unresolved component without a version", component)
	}
	if len(result.BOM.Degraded()) != len(result.Degraded) {
		t.Fatalf("the document does not record why the scan is incomplete: %+v", result.BOM.Metadata)
	}
}

// A solution with central package management keeps its projects in
// subdirectories: they are found and their versions resolved.
func TestRunReadsASolutionWithCentralPackageManagement(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{
		"Backend.sln": `Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\Api\Api.csproj", "{1}"`,
		"Directory.Packages.props": `<Project><ItemGroup>
			<PackageVersion Include="MimeKit" Version="4.3.0" />
			<PackageVersion Include="Unused" Version="1.0.0" />
		</ItemGroup></Project>`,
		"src/Api/Api.csproj": `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="MimeKit" /></ItemGroup></Project>`,
	}))
	if len(result.Dependencies) != 1 {
		t.Fatalf("dependencies = %+v, want MimeKit@4.3.0 alone", result.Dependencies)
	}
	if _, ok := components(result)["MimeKit@4.3.0"]; !ok {
		t.Fatalf("dependencies = %+v, want MimeKit@4.3.0", result.Dependencies)
	}
	if reason := unresolvedDegradation(result); reason != "" {
		t.Fatalf("unexpected unresolved versions: %s", reason)
	}
}

// The versions installed are those of the lock file, not the floor of the
// range package.json declares.
func TestRunTakesNPMVersionsFromTheLockFile(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{
		"package.json":             `{"dependencies": {"svelte": "^5.0.0", "@ic/ui": "workspace:*"}, "devDependencies": {"vite": "^6.2.6"}, "workspaces": ["packages/*"]}`,
		"packages/ui/package.json": `{"name": "@ic/ui", "version": "0.3.0", "dependencies": {"@sveltejs/kit": "^2.16.0"}}`,
		"pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      svelte:
        specifier: ^5.0.0
        version: 5.55.1
    devDependencies:
      vite:
        specifier: ^6.2.6
        version: 6.4.2

packages:

  '@sveltejs/kit@2.56.1':
    resolution: {integrity: sha512-x}

  esbuild@0.24.2:
    resolution: {integrity: sha512-y}

  svelte@5.55.1:
    resolution: {integrity: sha512-z}

  vite@6.4.2:
    resolution: {integrity: sha512-w}
`,
	}))
	found := components(result)
	for _, want := range []string{"svelte@5.55.1", "vite@6.4.2", "@sveltejs/kit@2.56.1", "esbuild@0.24.2", "@ic/ui@0.3.0"} {
		if _, ok := found[want]; !ok {
			t.Errorf("missing %s in %+v", want, result.Dependencies)
		}
	}
	for _, stale := range []string{"svelte@5.0.0", "svelte@", "vite@6.2.6", "vite@", "@sveltejs/kit@"} {
		if _, ok := found[stale]; ok {
			t.Errorf("the manifest range %s survived the lock file", stale)
		}
	}
	if dep := found["svelte@5.55.1"]; !dep.Direct {
		t.Errorf("a dependency package.json declares is direct: %+v", dep)
	}
	if dep := found["@ic/ui@0.3.0"]; !dep.Local {
		t.Errorf("the workspace member is local: %+v", dep)
	}
	for _, dep := range matchableDeps(result.Dependencies) {
		if dep.Name == "@ic/ui" {
			t.Error("a workspace member was sent to vulnerability matching")
		}
	}
	if reason := unresolvedDegradation(result); reason != "" {
		t.Fatalf("unexpected unresolved versions: %s", reason)
	}
}

// Without a lock file a range resolves to nothing, and the scan says so.
func TestRunReportsRangesWithoutALockFile(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{
		"package.json": `{"dependencies": {"svelte": "^5.0.0", "left-pad": "1.3.0"}}`,
	}))
	if got := matchableDeps(result.Dependencies); len(got) != 1 || got[0].Name != "left-pad" {
		t.Fatalf("matched = %+v, want left-pad@1.3.0 only", got)
	}
	if !strings.Contains(unresolvedDegradation(result), "npm:svelte (^5.0.0)") {
		t.Fatalf("degraded = %v, want svelte named with its range", result.Degraded)
	}
}

// A root with no manifest has not had its components identified.
func TestRunWithoutAManifestIsIncomplete(t *testing.T) {
	result := offlineScan(t, writeProject(t, map[string]string{"README.md": "nothing to see"}))
	found := false
	for _, reason := range result.Degraded {
		found = found || strings.Contains(reason, "no recognised manifest")
	}
	if !found || result.Clean() {
		t.Fatalf("degraded = %v, want the missing manifest recorded", result.Degraded)
	}
}
